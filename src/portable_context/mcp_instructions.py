"""MCP server ``instructions`` for in-app write-back (Claude and Grok connectors)."""

# Shown to the model as FastMCP ``instructions``. ChatGPT is not a connector.
MCP_WRITEBACK_INSTRUCTIONS = """\
You are connected to a Portable Context instance via remote MCP.

When the user states something durable — a decision, a standing preference,
a fact about a named project, a next step, or a lesson worth keeping —
call the propose_update tool with:
- type: one of fact, preference, behavior_rule, decision, lesson, project
- id: a lowercase slug (for example decision.ship-daily-sync)
- title: a short label
- body: the durable text only
- project: the bundle slug when the content belongs to a project (prefer tagging)

Never propose:
- secrets, API keys, tokens, passwords, private keys, connection strings
- PII (emails, phone numbers, government IDs, financial account numbers, home addresses)
- anything the user asked not to store

propose_update writes inbox/ only. It does not apply or edit concept files.
Do not claim the context was updated until a human reviews and applies the proposal.

This connector is for Claude and Grok. ChatGPT is not a connector for this
server; ChatGPT uses the manual pctx pull <slug> --harness chatgpt-project
upload route.
"""
