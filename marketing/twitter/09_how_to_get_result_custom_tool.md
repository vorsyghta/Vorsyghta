# Twitter/X Post 9: HOW_TO_GET_RESULT (8.5x Reach)
**Format:** `How To [Get the Result]`
**Type:** Thread (5 tweets)
**Hashtags:** #MCP #ModelContextProtocol #AIAgents #Extensibility #Vorsyghta

---

## Thread

**How to add custom attack tools to the AI agent in 3 lines:** 🧵

1/ ```python
# 1. Define the tool (async, typed)
@mcp.tool()
async def attack_my_custom_tool(target: str, param: int) -> AttackResult:
    ...
```

2/ ```python
# 2. Register with MCP server
server.register_tool(attack_my_custom_tool)
```

3/ ```python
# 3. AI agent discovers it automatically via tools/list
# Next attack plan: "Use my_custom_tool for initial access"
```

4/ The MCP server exposes: VM lifecycle, command exec, attack tools, discovery tools, GUI automation.

Your tool becomes part of the agent's capability graph. No prompt engineering needed.

#MCP #ModelContextProtocol #AIAgents #Extensibility #Vorsyghta

---

## Single Tweet Version

**How to add custom attack tools to the AI agent in 3 lines:**

```python
@mcp.tool()
async def my_tool(target: str) -> Result: ...
server.register_tool(my_tool)
# AI agent discovers via tools/list
# Next plan: "Use my_tool for initial access"
```

MCP exposes: VM lifecycle, command exec, attack tools, discovery tools, GUI automation.

Your tool = first-class capability. Type-safe. No prompt engineering.

#MCP #AIAgents #Extensibility #Vorsyghta