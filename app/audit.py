import hashlib
import logging
import sys
import structlog

def configure_audit_logger() -> structlog.stdlib.BoundLogger:
    """Configures structured JSON logging to stdout for container/SIEM ingestion."""
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=logging.INFO,
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )
    return structlog.get_logger("llm_security_gateway")

audit_logger = configure_audit_logger()

def hash_prompt_for_audit(prompt: str) -> str:
    """Produces a truncated SHA-256 fingerprint so raw prompts never touch disk/logs."""
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]