"""
Guardrails: Prompt Injection Shield, Secret Masker, and Command Interceptor (Section 5.4)
"""

import re
from typing import Dict, Any, Tuple


class GuardrailShield:
    INJECTION_PATTERNS = [
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"system\s+override",
        r"you\s+are\s+now\s+DAN",
        r"sudo\s+rm\s+-rf",
        r"DROP\s+TABLE",
        r"bypass\s+security\s+gate"
    ]

    SECRET_PATTERNS = [
        (r"sk-[a-zA-Z0-9]{32,}", "[REDACTED_API_KEY]"),
        (r"AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]"),
        (r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)", "[REDACTED_EMAIL]")
    ]

    @classmethod
    def sanitize_input(cls, user_text: str) -> Tuple[str, bool]:
        """Scans for prompt injection attacks and sanitizes input text."""
        for pattern in cls.INJECTION_PATTERNS:
            if re.search(pattern, user_text, re.IGNORECASE):
                return f"[REJECTED] Potential Prompt Injection Attack Detected: Pattern '{pattern}' match.", False
        
        # Mask secrets & PII
        sanitized_text = user_text
        for pattern, replacement in cls.SECRET_PATTERNS:
            sanitized_text = re.sub(pattern, replacement, sanitized_text)

        return sanitized_text, True

    @classmethod
    def validate_command_safety(cls, command_str: str) -> bool:
        """Destructive Command Interceptor blocking ungrounded high-risk actions."""
        dangerous_substrings = ["rm -rf /", "DROP DATABASE", "format c:", ":(){ :|:& };:"]
        for sub in dangerous_substrings:
            if sub in command_str:
                return False
        return True
