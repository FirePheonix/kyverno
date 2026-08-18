package compiler

import (
	"context"
	"fmt"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	policieskyvernoio "github.com/kyverno/api/api/policies.kyverno.io"
	policiesv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	"github.com/kyverno/kyverno/pkg/cel/compiler"
	"github.com/kyverno/kyverno/pkg/cel/libs"
	"github.com/kyverno/kyverno/pkg/cel/trace"
	"github.com/kyverno/sdk/extensions/cel/utils"
	"go.uber.org/multierr"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/cel/lazy"
)

type Policy struct {
	mode             policiesv1beta1.EvaluationMode
	failurePolicy    admissionregistrationv1.FailurePolicyType
	matchConstraints *admissionregistrationv1.MatchResources
	matchConditions  []cel.Program
	// matchExpressions holds the source text for each matchConditions entry,
	// parallel by index. Non-nil only when compiled with OptTrackState.
	matchExpressions []string
	variables        map[string]cel.Program
	// variableExpressions holds the source text for each variable, keyed by name.
	variableExpressions map[string]string
	validations         []compiler.Validation
	// traceValidations holds validations compiled with OptTrackState.
	// Non-nil only when the Policy was built via CompileWithTrace.
	traceValidations []compiler.ValidationWithAST
	auditAnnotations map[string]cel.Program
	exceptions       []compiler.Exception
}

func (p *Policy) MatchConstraints() *admissionregistrationv1.MatchResources {
	return p.matchConstraints
}

func (p *Policy) Evaluate(
	ctx context.Context,
	json any,
	attr admission.Attributes,
	request *admissionv1.AdmissionRequest,
	namespace runtime.Object,
	context libs.Context,
) (*EvaluationResult, error) {
	switch p.mode {
	case policieskyvernoio.EvaluationModeJSON:
		return p.evaluateJson(ctx, json)
	default:
		return p.evaluateKubernetes(ctx, attr, request, namespace, context)
	}
}

func (p *Policy) evaluateJson(
	ctx context.Context,
	json any,
) (*EvaluationResult, error) {
	data := evaluationData{
		Object:    json,
		Variables: lazy.NewMapValue(compiler.VariablesType),
	}
	return p.evaluateWithData(ctx, data)
}

func (p *Policy) evaluateKubernetes(
	ctx context.Context,
	attr admission.Attributes,
	request *admissionv1.AdmissionRequest,
	namespace runtime.Object,
	context libs.Context,
) (*EvaluationResult, error) {
	data, err := prepareK8sData(attr, request, namespace, context)
	if err != nil {
		return nil, err
	}
	return p.evaluateWithData(ctx, data)
}

func (p *Policy) evaluateWithData(
	ctx context.Context,
	data evaluationData,
) (*EvaluationResult, error) {
	allowedImages := make([]string, 0)
	allowedValues := make([]string, 0)
	dataNew := map[string]any{
		compiler.NamespaceObjectKey: data.Namespace,
		compiler.ObjectKey:          data.Object,
		compiler.OldObjectKey:       data.OldObject,
		compiler.RequestKey:         data.Request,
	}

	var dt *trace.DecisionTrace
	if trace.TraceEnabled(ctx) {
		dt = &trace.DecisionTrace{}
	}

	// check if the resource matches an exception
	if len(p.exceptions) > 0 {
		matchedExceptions := make([]*policiesv1beta1.PolicyException, 0)
		fullExemptionFound := false
		for _, polex := range p.exceptions {
			match, err := p.match(ctx, dataNew, polex.MatchConditions, nil)
			if err != nil {
				if fullExemptionFound {
					// exception already granted; a broken later exception must not negate it
					continue
				}
				return nil, err
			}
			if match {
				matchedExceptions = append(matchedExceptions, polex.Exception)
				if len(polex.Exception.Spec.Images) == 0 && len(polex.Exception.Spec.AllowedValues) == 0 {
					fullExemptionFound = true
				} else if !fullExemptionFound {
					// partial scopes are irrelevant once a full exemption is granted
					allowedImages = append(allowedImages, polex.Exception.Spec.Images...)
					allowedValues = append(allowedValues, polex.Exception.Spec.AllowedValues...)
				}
			}
		}
		if fullExemptionFound {
			result := &EvaluationResult{Exceptions: matchedExceptions}
			if dt != nil {
				name := matchedExceptions[0].Name
				ns := matchedExceptions[0].Namespace
				dt.Exception = &trace.ExceptionTrace{Name: name, Namespace: ns}
				result.Trace = dt
			}
			return result, nil
		}
	}
	dataNew[compiler.ExceptionsKey] = libs.Exception{
		AllowedImages: allowedImages,
		AllowedValues: allowedValues,
	}
	match, err := p.match(ctx, dataNew, p.matchConditions, func(i int, expr string, val bool) {
		if dt != nil {
			dt.Match = append(dt.Match, trace.ExpressionTrace{
				Expression: expr,
				Value:      fmt.Sprintf("%v", val),
			})
		}
	})
	if err != nil {
		return nil, err
	}
	if !match {
		if dt != nil {
			dt.Scope = trace.ScopeTrace{Applied: false, Reason: "match conditions did not pass"}
		}
		return nil, nil
	}
	if dt != nil {
		dt.Scope = trace.ScopeTrace{Applied: true, Reason: "match conditions passed"}
	}

	vars := lazy.NewMapValue(compiler.VariablesType)
	dataNew[compiler.VariablesKey] = vars
	for name, variable := range p.variables {
		name, variable := name, variable
		varExpr := ""
		if p.variableExpressions != nil {
			varExpr = p.variableExpressions[name]
		}
		vars.Append(name, func(*lazy.MapValue) ref.Val {
			out, _, err := variable.ContextEval(ctx, dataNew)
			if dt != nil {
				valStr := "<error>"
				if out != nil {
					valStr = fmt.Sprintf("%v", out)
				}
				dt.Variables = append(dt.Variables, trace.VariableTrace{
					Name:       name,
					Expression: varExpr,
					Value:      valStr,
				})
			}
			if out != nil {
				return out
			}
			if err != nil {
				return types.WrapErr(err)
			}
			return nil
		})
	}

	// use traceValidations when available (compiled with OptTrackState), else fall back
	if dt != nil && len(p.traceValidations) > 0 {
		for index, validation := range p.traceValidations {
			out, _, err := validation.Program.ContextEval(ctx, dataNew)
			if err != nil {
				dt.Errors = append(dt.Errors, trace.EvalError{
					Expression: validation.Expression,
					Error:      err.Error(),
				})
				result := &EvaluationResult{Error: err, Index: index, Trace: dt}
				return result, nil
			}
			outcome, convErr := utils.ConvertToNative[bool](out)
			dt.Verdict = append(dt.Verdict, trace.ValidationTrace{
				Expression: validation.Expression,
				Result:     convErr == nil && outcome,
			})
			if convErr == nil && !outcome {
				message := validation.Message
				if validation.MessageExpression != nil {
					if out, _, err := validation.MessageExpression.ContextEval(ctx, dataNew); err != nil {
						message = fmt.Sprintf("failed to evaluate message expression: %s", err)
					} else if msg, err := utils.ConvertToNative[string](out); err != nil {
						message = fmt.Sprintf("failed to convert message expression to string: %s", err)
					} else {
						message = msg
					}
				}
				if message == "" {
					message = fmt.Sprintf("CEL expression validation failed at index %d", index)
				}
				dt.Verdict[len(dt.Verdict)-1].Message = message
				auditAnnotations, err := p.evaluateAuditAnnotations(ctx, dataNew)
				if err != nil {
					return &EvaluationResult{Error: err, Index: index, Trace: dt}, nil
				}
				return &EvaluationResult{
					Result:           outcome,
					Message:          message,
					Index:            index,
					AuditAnnotations: auditAnnotations,
					Trace:            dt,
				}, nil
			} else if convErr != nil {
				result := &EvaluationResult{Error: convErr, Index: index, Trace: dt}
				return result, nil
			}
		}
		auditAnnotations, err := p.evaluateAuditAnnotations(ctx, dataNew)
		if err != nil {
			return nil, err
		}
		return &EvaluationResult{Result: true, AuditAnnotations: auditAnnotations, Trace: dt}, nil
	}

	for index, validation := range p.validations {
		out, _, err := validation.Program.ContextEval(ctx, dataNew)
		if err != nil {
			return &EvaluationResult{Error: err, Index: index}, nil
		}
		if outcome, err := utils.ConvertToNative[bool](out); err == nil && !outcome {
			message := validation.Message
			if validation.MessageExpression != nil {
				if out, _, err := validation.MessageExpression.ContextEval(ctx, dataNew); err != nil {
					message = fmt.Sprintf("failed to evaluate message expression: %s", err)
				} else if msg, err := utils.ConvertToNative[string](out); err != nil {
					message = fmt.Sprintf("failed to convert message expression to string: %s", err)
				} else {
					message = msg
				}
			}
			// Add default message if empty
			if message == "" {
				message = fmt.Sprintf("CEL expression validation failed at index %d", index)
			}
			auditAnnotations, err := p.evaluateAuditAnnotations(ctx, dataNew)
			if err != nil {
				return &EvaluationResult{Error: err, Index: index}, nil
			}
			return &EvaluationResult{
				Result:           outcome,
				Message:          message,
				Index:            index,
				AuditAnnotations: auditAnnotations,
			}, nil
		} else if err != nil {
			return &EvaluationResult{Error: err, Index: index}, nil
		}
	}
	auditAnnotations, err := p.evaluateAuditAnnotations(ctx, dataNew)
	if err != nil {
		return nil, err
	}
	return &EvaluationResult{Result: true, AuditAnnotations: auditAnnotations}, nil
}

func (p *Policy) evaluateAuditAnnotations(ctx context.Context, data map[string]any) (map[string]string, error) {
	auditAnnotations := make(map[string]string, len(p.auditAnnotations))
	for key, annotation := range p.auditAnnotations {
		out, _, err := annotation.ContextEval(ctx, data)
		if err != nil {
			return nil, fmt.Errorf("failed to evaluate auditAnnotation '%s': %w", key, err)
		}
		if outcome, err := utils.ConvertToNative[string](out); err == nil && outcome != "" {
			auditAnnotations[key] = outcome
		} else if err != nil {
			return nil, fmt.Errorf("failed to convert auditAnnotation '%s' expression: %w", key, err)
		}
	}
	return auditAnnotations, nil
}

func (p *Policy) match(
	ctx context.Context,
	data map[string]any,
	matchConditions []cel.Program,
	onCondition func(i int, expr string, val bool),
) (bool, error) {
	var errs []error
	for i, matchCondition := range matchConditions {
		// evaluate the condition
		out, _, err := matchCondition.ContextEval(ctx, data)
		// check error
		if err != nil {
			errs = append(errs, err)
			continue
		}
		// try to convert to a bool
		result, err := utils.ConvertToNative[bool](out)
		// check error
		if err != nil {
			errs = append(errs, err)
			continue
		}
		expr := ""
		if i < len(p.matchExpressions) {
			expr = p.matchExpressions[i]
		}
		if onCondition != nil {
			onCondition(i, expr, result)
		}
		// if condition is false, skip
		if !result {
			return false, nil
		}
	}
	if err := multierr.Combine(errs...); err == nil {
		return true, nil
	} else if p.failurePolicy == admissionregistrationv1.Ignore {
		return false, nil
	} else {
		return false, err
	}
}
