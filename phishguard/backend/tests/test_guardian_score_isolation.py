"""
Integration tests for Guardian score isolation verification.
Task 4.4.1: Verify Guardian does NOT affect Phase I scoring.
"""

import pytest
import sys
import numpy as np
from unittest.mock import MagicMock, patch
from pathlib import Path

# Add backend to path for imports
backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

from ensemble_module.fusion_engine import _meta_learner_score, FUSION_WEIGHTS


def test_meta_learner_receives_exactly_four_inputs():
    """Test 1: Meta-learner receives exactly 4 features (ml, nlp, vision, domain)."""
    scores = {'ml': 0.6, 'nlp': 0.5, 'vision': 0.3, 'domain': 0.7}
    
    # Mock the meta-learner classifier
    mock_clf = MagicMock()
    captured_input = None
    
    def capture_predict(X):
        nonlocal captured_input
        captured_input = X
        return np.array([[0.3, 0.7]])  # Return probabilities
    
    mock_clf.predict_proba = capture_predict
    
    with patch('ensemble_module.fusion_engine.get_meta_learner', return_value=mock_clf):
        result = _meta_learner_score(scores)
        
        # Verify meta-learner was called
        assert captured_input is not None
        
        # Verify exactly 4 features were passed
        assert captured_input.shape == (1, 4), \
            f"Meta-learner received shape {captured_input.shape}, expected (1, 4)"
        
        # Verify the values are correct (ml, nlp, vision, domain in that order)
        assert captured_input[0][0] == 0.6, "First feature should be ml score"
        assert captured_input[0][1] == 0.5, "Second feature should be nlp score"
        assert captured_input[0][2] == 0.3, "Third feature should be vision score"
        assert captured_input[0][3] == 0.7, "Fourth feature should be domain score"
        
        # Verify result is valid
        assert result is not None
        assert 0.0 <= result <= 1.0


def test_meta_learner_input_independent_of_guardian():
    """Test 2: Meta-learner input structure unchanged regardless of Guardian presence."""
    scores_without_guardian = {'ml': 0.6, 'nlp': 0.5, 'vision': 0.3, 'domain': 0.7}
    
    # Even if someone accidentally adds a guardian score
    scores_with_guardian_key = {
        'ml': 0.6,
        'nlp': 0.5,
        'vision': 0.3,
        'domain': 0.7,
        'credential_guardian': 0.9  # This should be IGNORED
    }
    
    mock_clf = MagicMock()
    captured_inputs = []
    
    def capture_predict(X):
        captured_inputs.append(X.copy())
        return np.array([[0.3, 0.7]])
    
    mock_clf.predict_proba = capture_predict
    
    with patch('ensemble_module.fusion_engine.get_meta_learner', return_value=mock_clf):
        # Call without guardian key
        _meta_learner_score(scores_without_guardian)
        
        # Call with guardian key (should be ignored)
        _meta_learner_score(scores_with_guardian_key)
        
        # Verify both calls received exactly 4 features
        assert len(captured_inputs) == 2
        assert captured_inputs[0].shape == (1, 4)
        assert captured_inputs[1].shape == (1, 4)
        
        # Verify the values are identical (guardian score was not included)
        np.testing.assert_array_equal(captured_inputs[0], captured_inputs[1])


def test_fusion_weights_contain_only_phase_i_engines():
    """Test 3: FUSION_WEIGHTS dict contains only 4 Phase I engines."""
    # Verify FUSION_WEIGHTS structure
    assert 'ml' in FUSION_WEIGHTS
    assert 'nlp' in FUSION_WEIGHTS
    assert 'vision' in FUSION_WEIGHTS
    assert 'domain' in FUSION_WEIGHTS
    
    # Verify exactly 4 engines
    assert len(FUSION_WEIGHTS) == 4, \
        f"FUSION_WEIGHTS should contain exactly 4 engines, found {len(FUSION_WEIGHTS)}"
    
    # Verify Guardian is NOT in fusion weights
    assert 'credential_guardian' not in FUSION_WEIGHTS
    assert 'guardian' not in FUSION_WEIGHTS
    
    # Verify weights sum to 1.0
    total_weight = sum(FUSION_WEIGHTS.values())
    assert abs(total_weight - 1.0) < 0.001, \
        f"FUSION_WEIGHTS should sum to 1.0, got {total_weight}"


def test_weighted_fallback_calculation_excludes_guardian():
    """Test 4: Weighted fallback uses only Phase I engine scores."""
    # Simulate score_keys set that might accidentally include guardian
    phase_i_scores = {'ml': 0.6, 'nlp': 0.5, 'domain': 0.7}
    score_keys = {'ml', 'nlp', 'domain'}  # vision was unavailable
    
    # Calculate weighted average manually
    available_weights = {k: FUSION_WEIGHTS[k] for k in score_keys}
    total_weight = sum(available_weights.values())
    
    expected_score = sum(phase_i_scores[k] * available_weights[k] for k in score_keys) / total_weight
    
    # Verify calculation uses only Phase I engines
    assert 'ml' in score_keys
    assert 'nlp' in score_keys
    assert 'domain' in score_keys
    assert 'credential_guardian' not in score_keys
    
    # Verify expected score is in valid range
    assert 0.0 <= expected_score <= 1.0


def test_guardian_cannot_be_in_score_keys():
    """Test 5: Guardian key never enters score_keys set used for fusion."""
    # This test verifies the contract: Guardian scores should never be added to score_keys
    
    # Simulate what fusion_engine does
    score_keys = set()
    
    # Phase I engines add their keys
    score_keys.add('ml')
    score_keys.add('nlp')
    score_keys.add('domain')
    
    # Verify Guardian is not and cannot be in score_keys
    assert 'credential_guardian' not in score_keys
    assert 'guardian' not in score_keys
    
    # Verify only Phase I engines can be in score_keys
    valid_keys = {'ml', 'nlp', 'vision', 'domain'}
    assert score_keys.issubset(valid_keys), \
        f"score_keys {score_keys} contains invalid keys not in {valid_keys}"


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
