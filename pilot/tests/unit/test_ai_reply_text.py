"""BUG-176: Pilot's AI proxy reads the reply text whatever shape the
provider gives it — a list of parts (Mistral, reasoning models) included."""
import pytest

from src.routes.ai import _reply_text


@pytest.mark.parametrize("provider, data, text", [
    ("custom", {"choices": [{"message": {"content": "plain"}}]}, "plain"),
    ("custom", {"choices": [{"message": {"content": [
        {"type": "thinking", "thinking": [{"type": "text", "text": "hmm"}]},
        {"type": "text", "text": '{"a": '},
        {"type": "text", "text": "1}"},
    ]}}]}, '{"a": 1}'),
    ("openai", {"choices": [{"message": {"content": None}}]}, ""),
    ("openai", {"choices": []}, ""),
    ("anthropic", {"content": [{"type": "thinking", "thinking": "hmm"}, {"type": "text", "text": "answer"}]},
     "answer"),
    ("gemini", {"candidates": [{"content": {"parts": [{"text": "hmm", "thought": True}, {"text": "g"}]}}]}, "g"),
])
def test_the_reply_text_is_always_a_string(provider, data, text):
    assert _reply_text(provider, data) == text
