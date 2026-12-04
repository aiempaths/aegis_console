import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from dotenv import load_dotenv


load_dotenv()

MIDDLEWARE_ROOT = Path(__file__).resolve().parents[1]
if str(MIDDLEWARE_ROOT) not in sys.path:
    sys.path.insert(0, str(MIDDLEWARE_ROOT))


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    try:
        return max(minimum, float(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off"}


def _looks_like_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except (TypeError, json.JSONDecodeError):
        start = text.find("{")
        end = text.rfind("}")
        if start < 0 or end <= start:
            return False
        try:
            json.loads(text[start:end + 1])
            return True
        except json.JSONDecodeError:
            return False


class LLMRequestDispatcher:
    def __init__(self):
        self.api_key = os.getenv("LLM_API_KEY", "LOCAL_ONLY")
        self.endpoint = os.getenv("LLM_API_ENDPOINT", "http://localhost:11434/v1/chat/completions")
        self.model_name = os.getenv("LLM_MODEL_TARGET", "mistral:latest")
        self.timeout_s = _env_float("LLM_TIMEOUT_S", 120.0, 1.0)
        self.retries = _env_int("LLM_RETRIES", 1, 0)
        self.retry_backoff_s = _env_float("LLM_RETRY_BACKOFF_S", 1.0, 0.0)
        self.temperature = _env_float("LLM_TEMPERATURE", 0.0, 0.0)
        self.max_tokens = _env_int("LLM_MAX_TOKENS", 900, 1)
        self.json_mode = _env_bool("LLM_JSON_MODE", True)
        self.escalation_enabled = _env_bool("LLM_ESCALATION_ENABLED", True)
        self.escalation_model = os.getenv("LLM_ESCALATION_MODEL", "mistral:latest")

    def dispatch_agentic_audit(
        self,
        system_instruction: str,
        populated_payload: str,
        model: Optional[str] = None,
        max_tokens: Optional[int] = None,
        timeout_s: Optional[float] = None,
        require_json: bool = False,
    ) -> Dict[str, Any]:
        target_model = model or self.model_name
        target_max_tokens = int(max_tokens) if max_tokens is not None else self.max_tokens
        target_timeout = float(timeout_s) if timeout_s is not None else self.timeout_s
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        request_body = {
            "model": target_model,
            "messages": [
                {"role": "system", "content": system_instruction.strip()},
                {"role": "user", "content": populated_payload.strip()},
            ],
            "temperature": self.temperature,
            "max_tokens": target_max_tokens,
        }
        if self.json_mode:
            request_body["response_format"] = {"type": "json_object"}

        encoded_data = json.dumps(request_body).encode("utf-8")
        request_fingerprint = hashlib.sha256(encoded_data).hexdigest()
        last_result: Dict[str, Any] = {
            "status": "ERROR",
            "error": "No response received from model server.",
            "model": target_model,
        }
        retryable = False
        total_attempts = self.retries + 1
        terminal_attempt = total_attempts

        for attempt in range(1, total_attempts + 1):
            retryable = False
            try:
                request_hook = urllib.request.Request(
                    self.endpoint,
                    data=encoded_data,
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(request_hook, timeout=target_timeout) as response:
                    parsed_response = json.loads(response.read().decode("utf-8"))

                choices = parsed_response.get("choices") or []
                if not choices:
                    last_result = {
                        "status": "ERROR",
                        "error": "Empty choices matrix returned from model server.",
                        "model": target_model,
                    }
                    terminal_attempt = attempt
                    break

                choice = choices[0] or {}
                message = choice.get("message") or {}
                analysis = message.get("content")
                if not isinstance(analysis, str) or not analysis.strip():
                    last_result = {
                        "status": "ERROR",
                        "error": "Empty assistant content returned from model server.",
                        "model": target_model,
                    }
                    terminal_attempt = attempt
                    break

                analysis = analysis.strip()
                truncated = choice.get("finish_reason") == "length"
                if require_json and not _looks_like_json(analysis):
                    last_result = {
                        "status": "ERROR",
                        "error": "Model returned non-JSON content.",
                        "analysis": analysis,
                        "model": target_model,
                        "truncated": truncated,
                    }
                    retryable = True
                    continue

                return {
                    "status": "SUCCESS",
                    "analysis": analysis,
                    "attempts": attempt,
                    "request_sha256": request_fingerprint,
                    "model": target_model,
                    "truncated": truncated,
                }

            except urllib.error.HTTPError as http_err:
                retryable = True
                error_body = ""
                try:
                    error_body = http_err.read().decode("utf-8", errors="ignore")[:400]
                except Exception:
                    error_body = ""
                suffix = f" Body: {error_body}" if error_body else ""
                last_result = {
                    "status": "NETWORK_FAULT",
                    "error": f"HTTP {http_err.code}: {http_err.reason}.{suffix}",
                    "model": target_model,
                }
            except urllib.error.URLError as network_err:
                retryable = True
                error_msg = str(network_err.reason)
                if "Connection refused" in error_msg or "11434" in self.endpoint:
                    last_result = {
                        "status": "CONNECTION_FAILURE",
                        "error": f"Ollama server appears offline. Ensure application is running on port 11434. ({error_msg})",
                        "model": target_model,
                    }
                else:
                    last_result = {
                        "status": "NETWORK_FAULT",
                        "error": f"Urllib execution barrier: {error_msg}",
                        "model": target_model,
                    }
            except TimeoutError as timeout_err:
                retryable = True
                last_result = {
                    "status": "TIMEOUT",
                    "error": f"Model request exceeded {target_timeout}s timeout: {timeout_err}",
                    "model": target_model,
                }
            except Exception as general_fault:
                last_result = {
                    "status": "PIPELINE_FAULT",
                    "error": str(general_fault),
                    "model": target_model,
                }

            if retryable and attempt < total_attempts:
                time.sleep(self.retry_backoff_s * (2 ** (attempt - 1)))
            else:
                terminal_attempt = attempt
                break

        last_result["attempts"] = terminal_attempt
        last_result["request_sha256"] = request_fingerprint
        return last_result


if __name__ == "__main__":
    print("[*] Testing Runtime Live Request Dispatcher Connection...")
    dispatcher = LLMRequestDispatcher()
    print(f"    - Target Endpoint: {dispatcher.endpoint}")
    print(f"    - Target Model:    {dispatcher.model_name}")
    print(f"    - JSON Mode:       {dispatcher.json_mode}")
    print(f"    - Timeout:         {dispatcher.timeout_s}s")
    print(f"    - Retries:         {dispatcher.retries}")

    echo_result = dispatcher.dispatch_agentic_audit(
        system_instruction="Respond with the single word 'READY' if you can read this.",
        populated_payload="<handshake_test></handshake_test>",
    )
    print(f"[*] Connection Result: {echo_result['status']}")
    print(f"[*] Attempts:          {echo_result.get('attempts')}")
    print(f"[*] Server Response:  {echo_result.get('analysis', echo_result.get('error'))}")
