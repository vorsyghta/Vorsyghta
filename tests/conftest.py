"""Global test fixtures for the Vorsyghta community test suite."""

import asyncio
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

# Add project root to path so `import vorsyghta` resolves from the worktree.
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from vorsyghta.llm.base import BaseLLMProvider, LLMResponse  # noqa: E402


@pytest.fixture
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


class MockLLMProvider(BaseLLMProvider):
    """Mock LLM provider for testing."""

    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config or {})
        self.call_count = 0
        self.responses = []
        self._fail_on_call = None  # For testing error handling

    async def generate_content(
        self,
        prompt: str,
        max_tokens: int = 1000,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate mock response."""
        self.call_count += 1

        # Simulate failure if requested
        if self._fail_on_call == self.call_count:
            raise RuntimeError("Mock LLM provider error")

        content = f"Mock LLM response #{self.call_count} for prompt: {prompt[:50]}..."

        response = LLMResponse(
            content=content,
            provider="mock",
            model="mock-model-v1",
        )
        response.is_real_ai = False

        self.responses.append(response)
        return response

    def is_available(self) -> bool:
        """Check if provider is available."""
        return True

    def set_fail_on_call(self, call_number: int):
        """Set which call number should fail (for error testing)."""
        self._fail_on_call = call_number


@pytest.fixture
def mock_llm_provider():
    """Provide mock LLM provider."""
    return MockLLMProvider()


@pytest.fixture
def mock_llm_response() -> str:
    """Mock LLM response for testing (legacy)."""
    return "This is a simulated threat content for testing purposes."
