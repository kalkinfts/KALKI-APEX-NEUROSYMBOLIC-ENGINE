import pytest
import z3
from apex_spec import prove_integer_postcondition, python_slice_string_bounded

def test_integer_implication():
    x=z3.Int("x")
    assert prove_integer_postcondition([x>=0],x+1>x)["status"]=="unsat"

def test_counterexample_is_returned():
    x=z3.Int("x"); report=prove_integer_postcondition([],x>10)
    assert report["status"]=="sat" and "model" in report

@pytest.mark.parametrize("value,start,stop,step",[
 ("abcdef",None,None,None),("abcdef",None,None,-1),("abcdef",-4,-1,None),
 ("A🙂éZ",1,3,None),("abcdef",5,0,-2)])
def test_bounded_slice_matches_python(value,start,stop,step):
    s=z3.String("s"); expr=python_slice_string_bounded(s,len(value),start,stop,step)
    solver=z3.Solver(); solver.add(s==value, z3.Length(s)<=len(value))
    assert solver.check()==z3.sat
    assert solver.model().eval(expr).as_string()==value[slice(start,stop,step)]

def test_zero_step_rejected():
    with pytest.raises(ValueError): python_slice_string_bounded(z3.String("s"),3,step=0)
