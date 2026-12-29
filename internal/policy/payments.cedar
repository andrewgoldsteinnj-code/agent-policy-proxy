// Payments policy for the sample "buyer" agent (DECISIONS D21).
// This file is this repo's own. It is added to lab.cedar, which stays the
// Identity Lab's file, unchanged and hash-pinned. The mandate limits in
// internal/mandate decide what a purchase may say; this file only decides
// who may call the tool at all.

// buyer: read documents, and make purchases
permit (
  principal == Agent::"buyer",
  action == Action::"read_doc",
  resource == ToolServer::"lab"
)
when { context.scopes.contains("tools:read") };

permit (
  principal == Agent::"buyer",
  action == Action::"purchase",
  resource == ToolServer::"lab"
)
when { context.scopes.contains("payments:spend") };
