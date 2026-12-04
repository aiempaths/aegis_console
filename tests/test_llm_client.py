import json
import urllib.error

from services import llm_client


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        return self.payload


def configure(monkeypatch):
    monkeypatch.setenv("LLM_TIMEOUT_S", "5")
    monkeypatch.setenv("LLM_RETRIES", "1")
    monkeypatch.setenv("LLM_RETRY_BACKOFF_S", "0")
    monkeypatch.setenv("LLM_JSON_MODE", "1")


def test_retries_timeout_then_succeeds(monkeypatch):
    configure(monkeypatch)
    attempts = []

    def fake_urlopen(request, timeout):
        attempts.append(timeout)
        if len(attempts) == 1:
            raise TimeoutError("timed out")
        return FakeResponse({"choices": [{"message": {"content": "READY"}}]})

    monkeypatch.setattr(llm_client.urllib.request, "urlopen", fake_urlopen)
    result = llm_client.LLMRequestDispatcher().dispatch_agentic_audit("system", "payload")

    assert result["status"] == "SUCCESS"
    assert result["analysis"] == "READY"
    assert result["attempts"] == 2
    assert attempts == [5.0, 5.0]


def test_empty_choices_is_not_retried(monkeypatch):
    configure(monkeypatch)
    attempts = []

    def fake_urlopen(request, timeout):
        attempts.append(timeout)
        return FakeResponse({"choices": []})

    monkeypatch.setattr(llm_client.urllib.request, "urlopen", fake_urlopen)
    result = llm_client.LLMRequestDispatcher().dispatch_agentic_audit("system", "payload")

    assert result["status"] == "ERROR"
    assert result["attempts"] == 1
    assert len(attempts) == 1


def test_connection_refused_is_classified(monkeypatch):
    configure(monkeypatch)

    def fake_urlopen(request, timeout):
        raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

    monkeypatch.setattr(llm_client.urllib.request, "urlopen", fake_urlopen)
    result = llm_client.LLMRequestDispatcher().dispatch_agentic_audit("system", "payload")

    assert result["status"] == "CONNECTION_FAILURE"
    assert result["attempts"] == 2
    assert "request_sha256" in result


def test_request_uses_json_mode_and_model_override(monkeypatch):
    configure(monkeypatch)
    bodies = []

    def fake_urlopen(request, timeout):
        bodies.append(json.loads(request.data.decode("utf-8")))
        return FakeResponse({"choices": [{"message": {"content": '{"verdict":"ok"}'}, "finish_reason": "stop"}]})

    monkeypatch.setattr(llm_client.urllib.request, "urlopen", fake_urlopen)
    result = llm_client.LLMRequestDispatcher().dispatch_agentic_audit(
        "system",
        "payload",
        model="deep-model",
        max_tokens=1234,
        require_json=True,
    )

    assert result["status"] == "SUCCESS"
    assert result["model"] == "deep-model"
    assert bodies[0]["model"] == "deep-model"
    assert bodies[0]["max_tokens"] == 1234
    assert bodies[0]["response_format"] == {"type": "json_object"}


def test_non_json_response_is_retried(monkeypatch):
    configure(monkeypatch)
    responses = [
        {"choices": [{"message": {"content": "not json"}}]},
        {"choices": [{"message": {"content": '{"verdict":"ok"}'}}]},
    ]

    def fake_urlopen(request, timeout):
        return FakeResponse(responses.pop(0))

    monkeypatch.setattr(llm_client.urllib.request, "urlopen", fake_urlopen)
    result = llm_client.LLMRequestDispatcher().dispatch_agentic_audit(
        "system",
        "payload",
        require_json=True,
    )

    assert result["status"] == "SUCCESS"
    assert result["attempts"] == 2
