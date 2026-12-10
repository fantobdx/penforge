"""Client du serveur MCP du worker pentest (container pentest)."""

import asyncio
import json
import os

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

PENTEST_MCP_URL = os.environ.get("PENTEST_MCP_URL", "http://pentest:8766/mcp")
CALL_TIMEOUT_S = 10


async def _call(tool, arguments):
    headers = {"Authorization": f"Bearer {os.environ['PENTEST_MCP_TOKEN']}"}
    async with streamablehttp_client(PENTEST_MCP_URL, headers=headers, timeout=CALL_TIMEOUT_S) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, arguments or {})
    if result.isError:
        raise RuntimeError(f"outil MCP {tool} en erreur : {result.content[0].text}")
    return json.loads(result.content[0].text)


def call_tool(tool, arguments=None):
    return asyncio.run(asyncio.wait_for(_call(tool, arguments), CALL_TIMEOUT_S))
