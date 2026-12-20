"""Explicit Z3 helpers; results apply only to the supplied formulas."""
from __future__ import annotations
from typing import Any

def prove_integer_postcondition(assumptions:list[Any],postcondition:Any)->dict[str,str]:
    """Check assumptions AND NOT(postcondition), returning SAT/UNSAT/UNKNOWN."""
    try: import z3
    except ImportError as exc: raise RuntimeError("Install z3-solver to use SMT helpers") from exc
    solver=z3.Solver(); solver.add(*assumptions); solver.add(z3.Not(postcondition))
    result=solver.check(); report={"status":str(result),"meaning":""}
    if result==z3.unsat:
        report["meaning"]="Negated postcondition is unsatisfiable under the supplied assumptions."
    elif result==z3.sat:
        report["meaning"]="A counterexample exists for the supplied assumptions and encoding."
        report["model"]=str(solver.model())
    else:
        report["meaning"]="Solver could not decide the obligation."
        report["reason_unknown"]=solver.reason_unknown()
    return report

def python_slice_string_bounded(value:Any,max_length:int,start:int|None=None,stop:int|None=None,step:int|None=None)->Any:
    """Encode Python slicing over a Z3 String when its length is <= max_length.

    Bounds and step are concrete. Correctness requires the caller to assert
    Length(value) <= max_length. Z3 string indexing follows code-point semantics.
    """
    try: import z3
    except ImportError as exc: raise RuntimeError("Install z3-solver to use SMT helpers") from exc
    if max_length<0: raise ValueError("max_length must be non-negative")
    if step==0: raise ValueError("slice step cannot be zero")
    length=z3.Length(value); result=z3.StringVal("")
    for n in reversed(range(max_length+1)):
        indexes=range(*slice(start,stop,step).indices(n))
        chars=[z3.SubString(value,z3.IntVal(i),z3.IntVal(1)) for i in indexes]
        selected=(z3.Concat(*chars) if len(chars) > 1 else chars[0] if chars else z3.StringVal(""))
        result=z3.If(length==n,selected,result)
    return result
