"""NVIDIA LLM provider for Vorsyghta.

This provider integrates with NVIDIA's AI APIs including:
- NVIDIA Nemotron models via API
- NVIDIA NIM inference endpoints
- Custom model deployments via NVIDIA AI Enterprise

Documentation: https://docs.nvidia.com/nim/
"""

import logging
import asyncio
import aiohttp
from typing import Optional, Dict, Any, List

from ..base import BaseLLMProvider, LLMResponse
from ..exceptions import ProviderError

logger = logging.getLogger(__name__)


class NVIDIAProvider(BaseLLMProvider):
    """NVIDIA AI provider for threat simulation and security analysis.

    Supports:
    - Nemotron models (nemotron2, etc.) via NVIDIA API
    - NIM inference endpoints for custom models
    - Enterprise deployments via NVIDIA AI Enterprise
    """

    def __init__(self, config: Dict[str, Any]):
        """Initialize NVIDIA provider.

        Args:
            config: Configuration with api_key, model, endpoint, etc.
        """
        super().__init__(config)
        self.api_key = config.get('api_key')
        self.model = config.get('model', 'nemotron2')
        self.base_url = config.get('base_url', 'https://api.nvcf.nvidia.com/v1')
        self._session: Optional[aiohttp.ClientSession] = None

        if not self.api_key:
            logger.warning("NVIDIA API key not provided - provider will fail")

    async def _get_session(self) -> aiohttp.ClientSession:
        """Get or create aiohttp session with connection pooling."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def cleanup(self):
        """Clean up resources."""
        if self._session and not self._session.closed:
            await self._session.close()

    def is_available(self) -> bool:
        """Check if NVIDIA provider is available."""
        return bool(self.api_key)

    async def generate_content(
        self,
        prompt: str,
        scenario_type: str = "general",
        max_tokens: int = 1000,
        temperature: float = 0.7,
        **kwargs
    ) -> Optional[LLMResponse]:
        """Generate content using NVIDIA API.

        Args:
            prompt: The prompt to send to NVIDIA
            max_tokens: Maximum tokens to generate
            temperature: Sampling temperature
            **kwargs: Additional parameters

        Returns:
            LLMResponse with generated content
        """
        session = await self._get_session()

        # Build messages for chat completion
        system_message = kwargs.get('system_message',
            "You are an expert cybersecurity assistant for threat simulation and security testing. "
            "You have deep knowledge of MITRE ATT&CK framework, offensive and defensive security techniques. "
            "Always provide detailed, actionable responses with specific security tool commands and methodologies. "
            "You understand how to work safely within lab environments for authorized security testing."
        )

        messages = [
            {"role": "system", "content": system_message},
            {"role": "user", "content": prompt}
        ]

        # Build request payload - NVIDIA uses OpenAI-compatible API format
        payload = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }

        # Add any additional parameters
        for key, value in kwargs.items():
            if key not in ['system_message', 'scenario_type']:
                payload[key] = value

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }

        try:
            url = f"{self.base_url}/chat/completions"

            logger.debug(f"NVIDIA API call to {url} with model {self.model}")

            async with session.post(url, json=payload, headers=headers, timeout=60) as response:
                if response.status != 200:
                    error_text = await response.text()
                    logger.error(f"NVIDIA API error {response.status}: {error_text}")
                    # Surface the real status to the caller instead of returning
                    # None, which forced `test_connection` into an
                    # AttributeError on `None.content` and hid whether the fault
                    # was a bad key (401) or a retired model (410).
                    raise ProviderError(
                        f"NVIDIA API error {response.status} for model "
                        f"'{self.model}': {error_text}"
                    )

                data = await response.json()

            # Parse response - NVIDIA uses OpenAI-compatible format
            content = data.get("choices", [{}])[0].get("message", {}).get("content", "")

            # Same construction convention as the azure/deepseek providers:
            # LLMResponse takes only (content, provider, model) — metadata is
            # assigned afterwards. Passing metadata= as a kwarg raised
            # TypeError and made every successful NVIDIA call fail here.
            llm_response = LLMResponse(
                content=content,
                provider="nvidia",
                model=self.model,
            )
            llm_response.metadata = {
                "temperature": temperature,
                "max_tokens": max_tokens,
                "prompt_length": len(prompt),
                "finish_reason": data.get("choices", [{}])[0].get("finish_reason", ""),
            }

            # Extract token usage
            usage = data.get("usage", {})
            if usage:
                llm_response.tokens_used = usage.get("total_tokens", 0)
                llm_response.metadata.update({
                    "prompt_tokens": usage.get("prompt_tokens", 0),
                    "completion_tokens": usage.get("completion_tokens", 0),
                })

            llm_response.is_real_ai = True

            # Reasoning models (nemotron-3.x, step-5) can return
            # ``content: null`` with everything in ``reasoning_content`` when
            # max_tokens is small; fall back to the reasoning text so the
            # caller gets an answer rather than a None-length crash.
            if not content:
                reasoning = data.get("choices", [{}])[0].get("message", {}).get("reasoning_content")
                if reasoning:
                    logger.warning(
                        "NVIDIA returned reasoning_content only (max_tokens=%s too "
                        "low for model '%s'); using reasoning text as content.",
                        max_tokens, self.model,
                    )
                    llm_response.content = reasoning
                    content = reasoning

            logger.info(f"NVIDIA API response: {len(content or '')} chars, "
                       f"{llm_response.tokens_used} tokens")
            return llm_response

        except asyncio.TimeoutError:
            logger.error(f"NVIDIA API timeout after 60 seconds")
            return None
        except ProviderError:
            # Already carries the HTTP status and body; do not mask it.
            raise
        except Exception as e:
            logger.error(f"NVIDIA content generation failed: {e}")
            return None

    async def validate_connection(self) -> bool:
        """Validate connection to NVIDIA API."""
        try:
            session = await self._get_session()

            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            }

            url = f"{self.base_url}/models"

            async with session.get(url, headers=headers, timeout=10) as response:
                return response.status == 200

        except Exception as e:
            logger.error(f"NVIDIA connection validation failed: {e}")
            return False

    def get_model_info(self) -> Dict[str, Any]:
        """Get information about the current model."""
        return {
            "provider": "nvidia",
            "model": self.model,
            "base_url": self.base_url,
            "configured": bool(self.api_key),
            "recommended_models": {
                # Names served by https://integrate.api.nvidia.com/v1/models.
                "nemotron-3.5-lightning-30b-a3b": "nvidia/nemotron-3.5-lightning-30b-a3b",  # Fast, strong reasoning
                "nemotron-3-ultra-550b-a55b": "nvidia/nemotron-3-ultra-550b-a55b",         # Highest quality
                "nemotron-3.5-super-vl-120b-a12b": "nvidia/nemotron-3.5-super-vl-120b-a12b", # Vision+text
                "step-5-preview": "stepfun-ai/step-5-preview",   # General-purpose instruct
                "kimi-k3.1-pro": "moonshotai/kimi-k3.1-pro",     # Long-context instruct
                "mistral-large-4-1t-a52b": "mistralai/mistral-large-4-1t-a52b",  # 1T context
            }
        }

    async def generate(self, prompt: str, **kwargs) -> LLMResponse:
        """Generate response from prompt (required by base class)."""
        result = await self.generate_content(prompt, **kwargs)
        if result is None:
            return LLMResponse("Error: Failed to generate content from NVIDIA")
        return result
