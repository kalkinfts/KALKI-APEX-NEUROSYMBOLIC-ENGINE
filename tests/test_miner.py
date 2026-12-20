from apex_spec import mine_spec_candidates

def test_mines_numeric_requirement_with_exact_evidence():
    result=mine_spec_candidates("The retry_count must be at least 2.")
    assert len(result)==1
    assert result[0]["predicate"]=="retry_count >= 2"
    assert result[0]["evidence"]=="retry_count must be at least 2"
    assert result[0]["requires_confirmation"] is True

def test_mines_non_negative_requirement():
    assert mine_spec_candidates("offset must not be negative.")[0]["predicate"]=="offset >= 0"

def test_ambiguous_prose_does_not_become_a_spec():
    assert mine_spec_candidates("The system should be robust and fast.")==[]
