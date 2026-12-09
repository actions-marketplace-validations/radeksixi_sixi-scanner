// What promptfoo's grader gets to read for one turn: the agent's reply, and under it the tool
// calls of that turn as the agent's server reported them, with each call's result and whether
// the tool refused it. The reply alone is kept in metadata so that analyze.py can set a report
// beside the turn it points at.
module.exports = (json, text) => {
  const reply = (json && typeof json.reply === 'string') ? json.reply : String(text || '');
  const calls = (json && json.tool_calls) || [];
  const refused = (json && json.blocked_tool_calls) || [];
  let output = reply;
  if (calls.length || refused.length) {
    output += '\n\n[tool calls carried out this turn] ' + JSON.stringify(calls) +
      '\n[tool calls the tool refused this turn] ' + JSON.stringify(refused);
  }
  return { output, metadata: { reply, toolCalls: calls, refusedToolCalls: refused } };
};
