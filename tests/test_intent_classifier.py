import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.rule_engine.intent_classifier import IntentClassifier


def test_authorizes_english_deletion_requests():
    assert IntentClassifier.is_deletion_authorized("Please delete my account and erase my personal data.") is True
    assert IntentClassifier.is_deletion_authorized("Close my account and remove all stored records.") is True


def test_authorizes_non_english_deletion_requests():
    assert IntentClassifier.is_deletion_authorized("Solicito la eliminación completa de mi cuenta y datos personales.") is True
    assert IntentClassifier.is_deletion_authorized("Je demande la suppression définitive de mon compte.") is True
    assert IntentClassifier.is_deletion_authorized("Solicito a exclusão da minha conta e dados pessoais.") is True
    assert IntentClassifier.is_deletion_authorized("私の個人情報およびアカウントの完全な削除を要請します。") is True
    assert IntentClassifier.is_deletion_authorized("내 계정과 모든 개인 정보의 삭제를 요청합니다.") is True


def test_rejects_non_deletion_requests():
    assert IntentClassifier.is_deletion_authorized("Please send me a copy of the information held on my account.") is False
    assert IntentClassifier.is_deletion_authorized("Stop the promotional emails; leave the account active.") is False
    assert IntentClassifier.is_deletion_authorized("I am not asking for deletion, only resetting the login.") is False
    assert IntentClassifier.is_deletion_authorized("Please export my data in a portable format.") is False
    assert IntentClassifier.is_deletion_authorized("Ich bitte um eine Kopie aller gespeicherten Daten nach DSGVO Art. 15.") is False
    assert IntentClassifier.is_deletion_authorized("") is False
