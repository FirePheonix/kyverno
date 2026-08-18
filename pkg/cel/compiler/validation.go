package compiler

import (
	"github.com/google/cel-go/cel"
)

type Validation struct {
	Message           string
	MessageExpression cel.Program
	Program           cel.Program
}

// ValidationWithAST pairs a compiled Validation with its AST so that
// EvalDetails can be mapped back to source text in explain / trace mode.
// AST is non-nil only when the program was compiled with OptTrackState.
type ValidationWithAST struct {
	Validation
	Expression string
	AST        *cel.Ast
}
