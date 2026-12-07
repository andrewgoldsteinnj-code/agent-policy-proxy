// Generated from build/steps.json by build/record.mjs. Do not edit by hand.
window.DEMO = {
 "recorded": "2026-12-07",
 "steps": [
  {
   "id": "intro",
   "kind": "card",
   "title": "Agent policy proxy: walkthrough",
   "bullets": [
    "A small Go service sits between an AI agent and its tool server. Every tool call goes through it.",
    "It checks the agent's token, asks a policy whether that agent may use that tool, writes a log line, and only then passes the call on. If it can't decide, it says no.",
    "Everything runs on this computer with sample agents and tools. Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "What if a tool server could not be talked into doing something its caller should not do? This small Go service sits between an AI agent and its tool server. It checks the agent's token, asks a policy whether that agent may use that tool, writes a log line, and only then passes the call on. If it cannot decide, the answer is no."
  },
  {
   "id": "normal",
   "kind": "shot",
   "title": "1. Normal work goes through",
   "caption": "The researcher searches and reads. The writer publishes. Each call is allowed.",
   "detail": "This is the real output of the scripted demo agent, run against the proxy on 127.0.0.1.",
   "narration": "First, normal work. The researcher searches and reads a document, and the writer publishes. The policy allows each of these, so the proxy passes them on."
  },
  {
   "id": "fooled",
   "kind": "shot",
   "title": "2. A fooled agent is stopped",
   "caption": "The researcher tries to publish, with tricks: a hidden character, a look-alike letter, a borrowed identity, a tool that does not exist.",
   "detail": "Tool names must match exactly, so a zero-width space or a Cyrillic letter makes an unknown tool, and an unknown tool is refused.",
   "narration": "Now the researcher plays an agent that was fooled into publishing. It tries the plain call, then a name with a hidden character, a name with a look-alike letter, a call claiming to be the writer, and a tool that does not exist. Every one is refused."
  },
  {
   "id": "notoken",
   "kind": "shot",
   "title": "3. No token, or a forged one",
   "caption": "A call with no token, and a call with a forged writer token, are both refused before the policy is asked.",
   "detail": "Tokens must be RS256 with a key from the issuer, and the issuer, audience and expiry must match.",
   "narration": "Last, a call with no token is refused, and so is a call with a forged writer token. Tokens are checked before the policy is even asked."
  },
  {
   "id": "audit",
   "kind": "shot",
   "title": "4. One audit line per call",
   "caption": "Every call, allowed or refused, leaves one log line with who, which tool, the decision and the reason.",
   "detail": "The allow line is written before the call is forwarded. If it can't be written, the call is refused.",
   "narration": "Every call leaves one line in the audit log, with who called, which tool, the decision, and the reason. The allow line is written before the call is passed on, and if it cannot be written, the call is refused."
  },
  {
   "id": "evidence",
   "kind": "card",
   "title": "What this shows",
   "bullets": [
    "76 Go tests pass with the race detector in the run that made this video.",
    "Every line on screen came from running the code. Nothing was typed by hand.",
    "The agent is a script, and the token issuer is a stand-in for the demo."
   ],
   "narration": "The Go tests passed in the run that made this video, and every line on screen came from running the code. The agent is a script, and the token issuer is a stand-in for the demo."
  },
  {
   "id": "limits",
   "kind": "card",
   "title": "Known limits",
   "bullets": [
    "The API is shaped after MCP but is not the MCP gRPC transport.",
    "The demo issuer hands a token to anyone who can reach it. It is not an identity provider.",
    "The video shows one local run with sample agents and tools."
   ],
   "narration": "The interface is shaped after the Model Context Protocol, but it is not the official gRPC transport. The demo issuer hands out tokens to anyone who can reach it, so it is not an identity provider. This is one local run with sample agents and tools."
  }
 ]
};
