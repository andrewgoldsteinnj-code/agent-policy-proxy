// Agent Identity Lab tool policy (DECISIONS D19).
// Deny by default: a call that no permit below matches is denied.
// A call needs the agent on the tool's allowlist AND the token scope the tool needs (D7).
// Tool names that aren't in toolserver/policy.py TOOLS never reach this policy.

// researcher: read tools only
permit (
  principal == Agent::"researcher",
  action in [Action::"search_docs", Action::"read_doc"],
  resource == ToolServer::"lab"
)
when { context.scopes.contains("tools:read") };

// writer: publish only
permit (
  principal == Agent::"writer",
  action == Action::"publish",
  resource == ToolServer::"lab"
)
when { context.scopes.contains("tools:publish") };
