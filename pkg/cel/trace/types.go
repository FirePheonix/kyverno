// Package trace defines the DecisionTrace type and helpers for opt-in
// per-evaluation explainability in the Kyverno CEL engine.
//
// Versioning label: trace.kyverno.io/v1alpha1
// This is a plain-Go struct for Phase 1; no CRD or API registration is needed.
package trace

// DecisionTrace is the structured record of a single CEL policy evaluation.
// It is nil unless trace mode is active (see WithTraceEnabled).
type DecisionTrace struct {
	PolicyName  string
	ResourceRef string
	Scope       ScopeTrace
	Match       []ExpressionTrace
	Variables   []VariableTrace
	Verdict     []ValidationTrace
	Exception   *ExceptionTrace
	Errors      []EvalError
}

// ScopeTrace records whether the policy applied to the resource and why.
type ScopeTrace struct {
	Applied bool
	Reason  string
}

// ExpressionTrace is a single match-condition result.
type ExpressionTrace struct {
	Expression string
	Value      string
}

// VariableTrace is the resolved value of a declared variable.
type VariableTrace struct {
	Name       string
	Expression string
	Value      string
}

// ValidationTrace is the result of a single validation expression.
type ValidationTrace struct {
	Expression string
	Result     bool
	Message    string
}

// ExceptionTrace records which PolicyException matched, if any.
type ExceptionTrace struct {
	Name      string
	Namespace string
}

// EvalError records an evaluation-time error attached to the expression that raised it.
type EvalError struct {
	Expression string
	Error      string
}
