"""
Integration tests for Credential Guardian ensemble integration.
Task 4.4.1: Verify Guardian as evidence-only contributor without affecting Phase I scoring.
"""

import pytest
import sys
from unittest.mock import AsyncMock, MagicMock, patch
from pathlib import Path

# Add backend to path for imports
backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

from ensemble_module.fusion_engine import calculate_ensemble_score


@pytest.fixture
def mock_guardian_assessment():
    """Mock Guardian assessment output."""
    return {
        'page_url': 'https://suspicious-login.example.com',
        'risk_level': 'HIGH',
        'risk_score': 0.85,
        'credential_features': {
            'password_fields': 1,
            'email_fields': 1,
            'login_form_detected': True,
            'credential_submission_risk': 'high'
        },
        'risk_factors': [
            'Password input field detected',
            'Login form with email and password fields',
            'Form submits to external domain'
        ]
    }


@pytest.fixture
def mock_guardian_evidence():
    """Mock Guardian ensemble evidence output."""
    return {
        'engine_status': {
            'status': 'available',
            'applicable': True,
            'evidence_only': True
        },
        'risk_level': 'HIGH',
        'risk_factors': [
            'Password input field detected',
            'Login form with email and password fields'
        ],
        'credential_features': {
            'password_fields': 1,
            'email_fields': 1,
            'login_form_detected': True
        }
    }


@pytest.fixture
def mock_domain_result_with_html():
    """Mock domain analysis result with HTML content."""
    return {
        'score': 0.3,
        'applicable': True,
        'domain_age_days': 30,
        'registrar': 'Example Registrar',
        'html_content': '<html><body><form><input type="password"></form></body></html>',
        'html_size_bytes': 1024,
        'html_content_type': 'text/html',
        'html_encoding': 'utf-8',
        'html_capture_status': 'success'
    }


@pytest.mark.asyncio
async def test_guardian_evidence_in_xai_payload(mock_guardian_assessment, mock_guardian_evidence):
    """Test 1: Guardian evidence appears in XAI payload when Guardian is available."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        mock_engine = MagicMock()
        mock_engine.assess_page.return_value = mock_guardian_assessment
        mock_engine.generate_ensemble_evidence.return_value = mock_guardian_evidence
        MockGuardian.return_value = mock_engine
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.6, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.5, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.4,
                'applicable': True,
                'html_content': '<html><form><input type="password"></form></html>'
            }
            
            result = await calculate_ensemble_score(
                url='https://suspicious-login.example.com',
                text='Login to your account'
            )
            
            # Verify Guardian evidence is in XAI
            assert 'xai' in result
            assert 'credential_guardian' in result['xai']
            assert result['xai']['credential_guardian'] is not None
            assert result['xai']['credential_guardian']['risk_level'] == 'HIGH'
            assert len(result['xai']['credential_guardian']['risk_factors']) > 0


@pytest.mark.asyncio
async def test_guardian_does_not_affect_meta_learner():
    """Test 2: Guardian does not affect meta-learner input (exactly 4 features)."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian, \
         patch.dict('os.environ', {'FUSION_META_LEARNER': 'enabled'}), \
         patch('ensemble_module.fusion_engine.get_meta_learner') as mock_meta:
        
        # Mock Guardian
        mock_engine = MagicMock()
        mock_engine.assess_page.return_value = {'risk_level': 'HIGH', 'risk_score': 0.9}
        mock_engine.generate_ensemble_evidence.return_value = {
            'engine_status': {'status': 'available', 'applicable': True},
            'risk_level': 'HIGH'
        }
        MockGuardian.return_value = mock_engine
        
        # Mock meta-learner to capture input
        mock_clf = MagicMock()
        captured_input = None
        
        def capture_predict(X):
            nonlocal captured_input
            captured_input = X
            return [[0.3, 0.7]]  # Return probabilities
        
        mock_clf.predict_proba = capture_predict
        mock_meta.return_value = mock_clf
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.6, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.5, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.4,
                'applicable': True,
                'html_content': '<html>test</html>'
            }
            
            result = await calculate_ensemble_score(
                url='https://test.example.com',
                text='Test page'
            )
            
            # Verify meta-learner received exactly 4 features (ml, nlp, vision, domain)
            assert captured_input is not None
            assert captured_input.shape[1] == 4, f"Meta-learner received {captured_input.shape[1]} features, expected 4"


@pytest.mark.asyncio
async def test_guardian_does_not_affect_weighted_fallback():
    """Test 3: Guardian does not affect weighted fallback score calculation."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian, \
         patch('ensemble_module.fusion_engine.get_meta_learner', return_value=None):  # Force weighted fallback
        
        # Mock Guardian reporting HIGH risk
        mock_engine = MagicMock()
        mock_engine.assess_page.return_value = {'risk_level': 'HIGH', 'risk_score': 0.95}
        mock_engine.generate_ensemble_evidence.return_value = {
            'engine_status': {'status': 'available', 'applicable': True},
            'risk_level': 'HIGH',
            'risk_factors': ['High credential theft risk']
        }
        MockGuardian.return_value = mock_engine
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            # Set low scores for all Phase I engines
            mock_ml.return_value = {'ml_score': 0.1, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.1, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.1,
                'applicable': True,
                'html_content': '<html>test</html>'
            }
            
            result = await calculate_ensemble_score(
                url='https://safe.example.com',
                text='Safe content'
            )
            
            # Verify ensemble score is low despite Guardian reporting HIGH risk
            ensemble_score = result.get('ensemble_score_percent', 0) / 100.0
            assert ensemble_score < 0.3, f"Expected low ensemble score (<0.3), got {ensemble_score}"
            
            # Verify Guardian evidence is present but didn't affect score
            assert 'credential_guardian' in result['xai']
            assert result['xai']['credential_guardian']['risk_level'] == 'HIGH'


@pytest.mark.asyncio
async def test_guardian_failure_does_not_break_ensemble():
    """Test 4: Guardian exceptions don't interrupt ensemble execution."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        # Make Guardian raise an exception
        mock_engine = MagicMock()
        mock_engine.assess_page.side_effect = RuntimeError("Guardian analysis failed")
        MockGuardian.return_value = mock_engine
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.6, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.5, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.4,
                'applicable': True,
                'html_content': '<html>test</html>'
            }
            
            # Should not raise exception
            result = await calculate_ensemble_score(
                url='https://test.example.com',
                text='Test'
            )
            
            # Verify ensemble still returned a valid result
            assert 'ensemble_score_percent' in result
            assert 'ensemble_risk_level' in result
            
            # Verify Guardian engine status shows error
            assert 'engine_status' in result
            assert 'credential_guardian' in result['engine_status']
            assert result['engine_status']['credential_guardian']['status'] == 'error'
            assert result['engine_status']['credential_guardian']['applicable'] == False


@pytest.mark.asyncio
async def test_html_filtered_from_domain_result():
    """Test 5: HTML content is removed from domain_result after Guardian analysis."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        mock_engine = MagicMock()
        mock_engine.assess_page.return_value = {'risk_level': 'LOW', 'risk_score': 0.1}
        mock_engine.generate_ensemble_evidence.return_value = {
            'engine_status': {'status': 'available', 'applicable': True},
            'risk_level': 'LOW'
        }
        MockGuardian.return_value = mock_engine
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.3, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.2, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.2,
                'applicable': True,
                'html_content': '<html><body>Test HTML content</body></html>',
                'html_size_bytes': 2048,
                'html_content_type': 'text/html',
                'html_encoding': 'utf-8',
                'html_capture_status': 'success'
            }
            
            result = await calculate_ensemble_score(
                url='https://test.example.com',
                text='Test'
            )
            
            # Verify no HTML fields in result
            html_fields = ['html_content', 'html_size_bytes', 'html_content_type',
                          'html_encoding', 'html_capture_status', 'html_capture_error']
            
            # Check redirect_analysis doesn't contain HTML
            if 'redirect_analysis' in result:
                for field in html_fields:
                    assert field not in result['redirect_analysis'], \
                        f"HTML field '{field}' found in redirect_analysis"


@pytest.mark.asyncio
async def test_guardian_not_invoked_when_disabled():
    """Test 6: Guardian is not invoked when GUARDIAN_READY is False."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', False), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.5, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.4, 'applicable': True}
            mock_domain.return_value = {'score': 0.3, 'applicable': True}
            
            result = await calculate_ensemble_score(
                url='https://test.example.com',
                text='Test'
            )
            
            # Verify Guardian was never instantiated
            MockGuardian.assert_not_called()
            
            # Verify no Guardian evidence in XAI
            assert 'xai' in result
            assert result['xai'].get('credential_guardian') is None
            
            # Verify no Guardian in engine_status
            assert 'credential_guardian' not in result.get('engine_status', {})


@pytest.mark.asyncio
async def test_guardian_not_invoked_without_html():
    """Test 7: Guardian is not invoked when HTML content is unavailable."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.5, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.4, 'applicable': True}
            # Domain result without html_content
            mock_domain.return_value = {'score': 0.3, 'applicable': True}
            
            result = await calculate_ensemble_score(
                url='https://test.example.com',
                text='Test'
            )
            
            # Verify Guardian was never instantiated (no HTML available)
            MockGuardian.assert_not_called()
            
            # Verify no Guardian evidence in XAI
            assert result['xai'].get('credential_guardian') is None


@pytest.mark.asyncio
async def test_html_capture_conditional_on_guardian_ready():
    """Test 8: HTML capture only occurs when GUARDIAN_READY is True."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        mock_engine = MagicMock()
        mock_engine.assess_page.return_value = {'risk_level': 'LOW', 'risk_score': 0.1}
        mock_engine.generate_ensemble_evidence.return_value = {
            'engine_status': {'status': 'available', 'applicable': True}
        }
        MockGuardian.return_value = mock_engine
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.3, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.2, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.2,
                'applicable': True,
                'html_content': '<html>captured</html>'
            }
            
            await calculate_ensemble_score(
                url='https://test.example.com',
                text='Test'
            )
            
            # Verify analyze_domain was called with include_html=True
            mock_domain.assert_called()
            call_args = mock_domain.call_args
            assert call_args is not None
            # Check if include_html was passed as True
            if 'include_html' in call_args.kwargs:
                assert call_args.kwargs['include_html'] == True


@pytest.mark.asyncio
async def test_guardian_engine_status_propagation():
    """Test 9: Guardian engine_status is properly propagated to response."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        mock_engine = MagicMock()
        mock_engine.assess_page.return_value = {'risk_level': 'MEDIUM', 'risk_score': 0.5}
        mock_engine.generate_ensemble_evidence.return_value = {
            'engine_status': {
                'status': 'available',
                'applicable': True,
                'evidence_only': True,
                'does_not_affect_scoring': True
            },
            'risk_level': 'MEDIUM'
        }
        MockGuardian.return_value = mock_engine
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.4, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.3, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.3,
                'applicable': True,
                'html_content': '<html>test</html>'
            }
            
            result = await calculate_ensemble_score(
                url='https://test.example.com',
                text='Test'
            )
            
            # Verify engine_status contains Guardian with correct fields
            assert 'engine_status' in result
            assert 'credential_guardian' in result['engine_status']
            guardian_status = result['engine_status']['credential_guardian']
            assert guardian_status['status'] == 'available'
            assert guardian_status['applicable'] == True
            assert guardian_status.get('evidence_only') == True


@pytest.mark.asyncio
async def test_no_sensitive_data_in_guardian_evidence():
    """Test 10: Guardian evidence does not contain actual password/OTP values."""
    with patch('ensemble_module.fusion_engine.GUARDIAN_READY', True), \
         patch('ensemble_module.fusion_engine.CredentialRiskEngine') as MockGuardian:
        
        # Mock Guardian assessment with credential features but no actual values
        mock_engine = MagicMock()
        mock_engine.assess_page.return_value = {
            'risk_level': 'HIGH',
            'risk_score': 0.9,
            'credential_features': {
                'password_fields': 2,
                'email_fields': 1,
                'otp_fields': 1,
                'login_form_detected': True
            }
        }
        mock_engine.generate_ensemble_evidence.return_value = {
            'engine_status': {'status': 'available', 'applicable': True},
            'risk_level': 'HIGH',
            'credential_features': {
                'password_fields': 2,
                'email_fields': 1,
                'otp_fields': 1,
                'login_form_detected': True
            },
            'risk_factors': [
                'Multiple password fields detected',
                'OTP field present'
            ]
        }
        MockGuardian.return_value = mock_engine
        
        with patch('ml.ml_service.predict_url') as mock_ml, \
             patch('nlp.nlp_service.analyze_text_with_nlp') as mock_nlp, \
             patch('domain_module.domain_service.analyze_domain') as mock_domain:
            
            mock_ml.return_value = {'ml_score': 0.6, 'applicable': True}
            mock_nlp.return_value = {'nlp_score': 0.5, 'applicable': True}
            mock_domain.return_value = {
                'score': 0.5,
                'applicable': True,
                'html_content': '<html><form><input type="password" value="secret123"></form></html>'
            }
            
            result = await calculate_ensemble_score(
                url='https://phishing.example.com',
                text='Login form'
            )
            
            # Verify Guardian evidence contains structural info only
            guardian_xai = result['xai']['credential_guardian']
            assert 'credential_features' in guardian_xai
            features = guardian_xai['credential_features']
            
            # Check that features are counts/booleans, not actual values
            assert isinstance(features.get('password_fields'), int)
            assert isinstance(features.get('email_fields'), int)
            assert isinstance(features.get('login_form_detected'), bool)
            
            # Verify no actual credential values in risk_factors
            risk_factors = guardian_xai.get('risk_factors', [])
            for factor in risk_factors:
                assert 'password' not in factor.lower() or 'field' in factor.lower(), \
                    "Risk factor should describe field presence, not values"
                assert 'secret' not in factor.lower()
                assert '@' not in factor  # No actual email addresses


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
