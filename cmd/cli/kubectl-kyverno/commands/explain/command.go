package explain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	policiesv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	"github.com/kyverno/kyverno/cmd/cli/kubectl-kyverno/command"
	"github.com/kyverno/kyverno/cmd/cli/kubectl-kyverno/policy"
	vpolcompiler "github.com/kyverno/kyverno/pkg/cel/policies/vpol/compiler"
	"github.com/kyverno/kyverno/pkg/cel/trace"
	"github.com/spf13/cobra"
	admissionv1 "k8s.io/api/admission/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/apiserver/pkg/admission"
	sigsyaml "sigs.k8s.io/yaml"
)

func Command() *cobra.Command {
	var policyFile string
	var resourceFile string
	var output string

	cmd := &cobra.Command{
		Use:          "explain",
		Short:        command.FormatDescription(true, websiteUrl, false, description...),
		Long:         command.FormatDescription(false, websiteUrl, false, description...),
		Example:      command.FormatExamples(examples...),
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return run(cmd.Context(), cmd.OutOrStdout(), policyFile, resourceFile, output)
		},
	}
	cmd.Flags().StringVarP(&policyFile, "policy", "p", "", "path to the ValidatingPolicy YAML file (required)")
	cmd.Flags().StringVarP(&resourceFile, "resource", "r", "", "path to the resource YAML file (required)")
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table | json | yaml")
	_ = cmd.MarkFlagRequired("policy")
	_ = cmd.MarkFlagRequired("resource")
	return cmd
}

func run(ctx context.Context, out io.Writer, policyFile, resourceFile, outputFmt string) error {
	loaded, err := policy.Load(nil, "", policyFile)
	if err != nil {
		return fmt.Errorf("loading policy: %w", err)
	}
	var vpol policiesv1beta1.ValidatingPolicyLike
	if len(loaded.ValidatingPolicies) > 0 {
		vpol = loaded.ValidatingPolicies[0]
	} else {
		return fmt.Errorf("no ValidatingPolicy found in %s", policyFile)
	}

	resource, err := loadResource(resourceFile)
	if err != nil {
		return fmt.Errorf("loading resource: %w", err)
	}

	c := vpolcompiler.NewCompiler()
	compiledPolicy, errs := c.CompileWithTrace(vpol, nil)
	if errs != nil {
		return fmt.Errorf("compiling policy: %v", errs)
	}

	traceCtx := trace.WithTraceEnabled(ctx)

	attr := admission.NewAttributesRecord(
		resource,
		nil,
		resource.GroupVersionKind(),
		resource.GetNamespace(),
		resource.GetName(),
		resource.GroupVersionKind().GroupVersion().WithResource(""),
		"",
		admission.Create,
		nil,
		false,
		nil,
	)

	result, err := compiledPolicy.Evaluate(traceCtx, nil, attr, (*admissionv1.AdmissionRequest)(nil), nil, nil)
	if err != nil {
		return fmt.Errorf("evaluation error: %w", err)
	}

	var dt *trace.DecisionTrace
	if result != nil && result.Trace != nil {
		dt = result.Trace
	} else {
		dt = &trace.DecisionTrace{}
	}
	dt.PolicyName = vpol.GetName()
	dt.ResourceRef = fmt.Sprintf("%s/%s (namespace: %s)",
		resource.GetKind(), resource.GetName(), resource.GetNamespace())

	switch outputFmt {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(dt)
	case "yaml":
		b, err := sigsyaml.Marshal(dt)
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	default:
		return renderTable(out, dt, result)
	}
}

func loadResource(path string) (*unstructured.Unstructured, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := utilyaml.NewYAMLOrJSONDecoder(f, 4096)
	var raw map[string]interface{}
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	return &unstructured.Unstructured{Object: raw}, nil
}

func renderTable(out io.Writer, dt *trace.DecisionTrace, result *vpolcompiler.EvaluationResult) error {
	fmt.Fprintf(out, "\nPolicy:   %s (ValidatingPolicy)\n", dt.PolicyName)
	fmt.Fprintf(out, "Resource: %s\n\n", dt.ResourceRef)

	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)

	scopeStatus := "applied"
	if !dt.Scope.Applied {
		scopeStatus = "skipped"
	}
	fmt.Fprintf(w, "SCOPE\t%s\t%s\n", scopeStatus, dt.Scope.Reason)

	for _, m := range dt.Match {
		fmt.Fprintf(w, "MATCH\t%s\t%s\n", m.Value, m.Expression)
	}

	for _, v := range dt.Variables {
		fmt.Fprintf(w, "VARIABLES\t%s\t%s\t-> %s\n", v.Name, v.Expression, v.Value)
	}

	if result != nil {
		verdict := "PASS"
		if result.Error != nil {
			verdict = "ERROR"
		} else if !result.Result {
			verdict = "FAIL"
		}
		for _, v := range dt.Verdict {
			status := "true"
			if !v.Result {
				status = "false"
			}
			fmt.Fprintf(w, "VERDICT\t%s\t%s\t-> %s\n", verdict, v.Expression, status)
			if v.Message != "" {
				fmt.Fprintf(w, "\t\tmessage: %q\n", v.Message)
			}
		}
		if len(dt.Verdict) == 0 {
			fmt.Fprintf(w, "VERDICT\t%s\t\n", verdict)
		}
	}

	for _, e := range dt.Errors {
		fmt.Fprintf(w, "ERROR\t%s\t%s\n", e.Expression, e.Error)
	}

	if dt.Exception != nil {
		fmt.Fprintf(w, "EXCEPTION\t%s/%s\t(policy exception matched)\n", dt.Exception.Namespace, dt.Exception.Name)
	}

	return w.Flush()
}
