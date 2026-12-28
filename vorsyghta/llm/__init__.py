"""LLM integration package for Vorsyghta (community edition).

Provides LLM provider abstraction for threat scenario generation.
"""

# Core models and enums
from .models import (
    ContentType,
    GenerationResult,
    LLMModel,
    LLMProvider,
    LLMProviderConfig,
    LLMRequest,
    LLMResponse,
    PromptContext,
    PromptTemplate,
)

# Base provider interface
from .base import BaseLLMProvider, LLMResponse as BaseLLMResponse

# Provider system
from .providers import (
    AnthropicProvider,
    AzureOpenAIProvider,
    DeepSeekProvider,
    NVIDIAProvider,
    OllamaProvider,
    OpenAIProvider,
    OpenRouterProvider,
    PydanticAIProvider,
)

# Manager
from .manager import LLMManager

# Exceptions
from .exceptions import LLMError, ProviderError

__all__ = [
    # Models and enums
    "ContentType",
    "GenerationResult",
    "LLMModel",
    "LLMProvider",
    "LLMProviderConfig",
    "LLMRequest",
    "LLMResponse",
    "PromptContext",
    "PromptTemplate",

    # Base provider
    "BaseLLMProvider",
    "BaseLLMResponse",

    # Providers
    "AnthropicProvider",
    "AzureOpenAIProvider",
    "DeepSeekProvider",
    "NVIDIAProvider",
    "OllamaProvider",
    "OpenAIProvider",
    "OpenRouterProvider",
    "PydanticAIProvider",

    # Manager
    "LLMManager",

    # Exceptions
    "LLMError",
    "ProviderError",
]
