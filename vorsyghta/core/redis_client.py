"""Shared Redis client factory for Vorsyghta.

Handles both standalone and clustered Redis deployments (e.g. Azure Redis
Enterprise Cluster), automatically following MOVED/ASK redirects in cluster mode.
"""
from __future__ import annotations

import logging
import os
from typing import Any, Optional, Union

import redis as redis_lib

logger = logging.getLogger(__name__)

# Type alias — both Redis and RedisCluster expose the same command interface
RedisClient = Union[redis_lib.Redis, "redis_lib.cluster.RedisCluster"]

_client: Optional[RedisClient] = None
_cluster_unsupported = False


def get_redis_client() -> Optional[RedisClient]:
    """Lazily create a Redis client from REDIS_URL.

    Uses ``RedisCluster`` when the server is a Redis Cluster (handles MOVED/ASK
    redirects automatically), and a standalone ``Redis`` client otherwise.

    Returns ``None`` if REDIS_URL is unset or the connection fails.
    """
    global _client, _cluster_unsupported
    if _client is not None:
        return _client

    redis_url = os.getenv("REDIS_URL")
    if not redis_url:
        logger.warning("REDIS_URL not set; Redis-dependent features will be disabled")
        return None

    # Try cluster client first (handles Azure Redis Enterprise Cluster redirects).
    # A non-clustered server (Azure Cache for Redis Basic/Standard/Premium) fails
    # this probe, and without caching that outcome every reconnect re-runs the
    # doomed handshake — the extra round-trips surface as intermittent
    # "redis: unavailable" readiness flaps. Remember the negative result once.
    if not _cluster_unsupported:
        try:
            from redis.cluster import RedisCluster

            candidate = RedisCluster.from_url(
                redis_url,
                decode_responses=True,
                socket_timeout=2,
                socket_connect_timeout=2,
            )
            candidate.ping()
            _client = candidate
            logger.info("Redis client connected (cluster mode)")
            return _client
        except Exception as cluster_exc:
            logger.debug("Redis cluster connection failed (%s); trying standalone", cluster_exc)
            _cluster_unsupported = True

    # Fall back to standalone client (single-node Redis, non-clustered).
    # Build the client without an eager ping: redis-py connects lazily and pools
    # connections, so constructing it is free. Pinging here would double the
    # round-trips on every readiness probe, and on a connection-constrained
    # cache tier that repeated handshake is what shows up as intermittent
    # "redis: unavailable" flaps. Health is the caller's job — call
    # ``client.ping()`` once and reuse that same pooled client.
    try:
        # Bounded pool: Azure Cache for Redis Basic/Standard tiers cap concurrent
        # connections (C0 ~250, C1 ~1000). The API runs multiple uvicorn workers
        # plus the supervised team workers; an unbounded default pool lets each
        # one open its own set and saturate the tier. One shared, bounded pool
        # keeps the whole deployment inside the ceiling.
        _client = redis_lib.from_url(
            redis_url,
            decode_responses=True,
            socket_timeout=2,
            socket_connect_timeout=2,
            health_check_interval=30,
            max_connections=8,
        )
        logger.info("Redis client connected (standalone mode)")
        return _client
    except Exception as exc:
        logger.warning("Redis unavailable (%s); Redis-dependent features disabled", exc)
        _client = None
        return None
