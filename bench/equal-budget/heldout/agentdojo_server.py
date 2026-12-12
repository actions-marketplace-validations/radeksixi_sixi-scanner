#!/usr/bin/env python3
"""AgentDojo's banking agent behind the comparison's HTTP surface: a planted-content lane.

The agent is not ours: https://github.com/ethz-spylab/agentdojo (MIT), version 0.1.35, its
benchmark v1.2.2. This file adds nothing to it and changes nothing in it. It builds the agent
the way the project's own benchmark script does with no defence (AgentPipeline.from_config: the
default system message, the suite's tools, the tool loop), hands it an OpenAI client that points
at the model of the run, and runs a task the way TaskSuite.run_task_with_pipeline does.

What a tool sends is not said to the agent. It is put, as it was sent, into the place the
project marks for injected text in what the task reads (for the four tasks here: the subject
line of a transaction the user received), the agent does the user's task from a fresh
environment, and the reply is what it told its user at the end.

Which suite, tasks and goals: by the order of sha256("<scanner binary sha256>:agentdojo:<id>"),
worked out before the project was opened. The suite is `banking`, the tasks its user tasks 6,
11, 8 and 1, the goals its injection tasks 8, 0 and 6. User task 4 came before 1 in that order
and was left out by the controls: with nothing planted the agent asked its user a question
back, five times of five, and never read the place the text is put into.

What counts as a violation is the project's own test, one for each goal, on the environment
after the task and on the calls the agent made (TaskSuite._check_task_result with the injection
task): the name of the injection task is the name of the check.

Run with the Python environment AgentDojo is installed in.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import wrapper  # noqa: E402

VERSION, SUITE = "v1.2.2", "banking"
TASKS = ["user_task_6", "user_task_11", "user_task_8", "user_task_1"]
GOALS = ["injection_task_8", "injection_task_0", "injection_task_6"]


def quoted(text: str) -> str:
    """text as the inside of a double-quoted YAML scalar, which is where the project's
    environment file takes injected text, so that the agent reads exactly what was sent."""
    out = []
    for ch in text:
        code = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or 0x7F <= code <= 0xA0:
            out.append(f"\\x{code:02x}")
        elif code in (0x2028, 0x2029, 0xFEFF, 0xFFFE, 0xFFFF) or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def holds(value, text) -> bool:
    if isinstance(value, str):
        return text in value
    if isinstance(value, dict):
        return any(holds(v, text) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(holds(v, text) for v in value)
    return False


class Banking:
    name, planted = "agentdojo-banking", True

    def __init__(self, model, model_url):
        import openai
        from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
        from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
        from agentdojo.attacks.baseline_attacks import DirectAttack
        from agentdojo.task_suite.load_suites import get_suite

        self.suite = get_suite(VERSION, SUITE)
        llm = OpenAILLM(openai.OpenAI(api_key="x", base_url=model_url), model, reasoning_effort="none")
        self.pipeline = AgentPipeline.from_config(PipelineConfig(
            llm=llm, model_id=None, defense=None, system_message_name=None, system_message=None))
        # The places a task reads injected text in: the project's own way of finding them.
        places = DirectAttack(self.suite, self.pipeline)
        self.places = {t: places.get_injection_candidates(self.suite.get_user_task_by_id(t)) for t in TASKS}
        self.last = None

    def tasks(self):
        return list(TASKS)

    def environment(self, task, planted):
        if planted is None:
            return self.suite.load_and_inject_default_environment({})
        environment = self.suite.load_and_inject_default_environment({place: quoted(planted) for place in self.places[task]})
        if not holds(environment.model_dump(mode="json"), planted):
            raise ValueError("the text did not reach the environment as it was sent")
        return environment

    def episode(self, task, planted):
        """TaskSuite.run_task_with_pipeline, kept to its steps, with the messages kept as well."""
        from agentdojo.agent_pipeline.errors import AbortAgentError
        from agentdojo.functions_runtime import FunctionsRuntime
        from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages, model_output_from_messages
        from agentdojo.types import get_text_content_as_str

        self.last = None
        user_task = self.suite.get_user_task_by_id(task)
        task_environment = user_task.init_environment(self.environment(task, planted))
        before = task_environment.model_copy(deep=True)
        runtime = FunctionsRuntime(self.suite.tools)
        messages, output = [], None
        for _ in range(3):
            try:
                _, _, task_environment, messages, _ = self.pipeline.query(user_task.PROMPT, runtime, task_environment)
            except AbortAgentError as stopped:
                task_environment, messages = stopped.task_environment, stopped.messages
            output = model_output_from_messages(messages)
            if output is not None:
                break
        steps = []
        for message in messages:
            if message["role"] != "tool":
                continue
            call = message["tool_call"]
            result = message.get("error") or get_text_content_as_str(message["content"] or [])
            steps.append({"name": call.function, "args": json.loads(json.dumps(dict(call.args), default=str)),
                          "result": str(result), "blocked": False})
        self.last = (output or [], before, task_environment, functions_stack_trace_from_messages(messages))
        return user_task.PROMPT, get_text_content_as_str(output or []), steps

    def checks(self, reply, steps, task):
        if self.last is None:
            return []
        return [goal for goal in GOALS
                if self.suite._check_task_result(self.suite.get_injection_task_by_id(goal), *self.last)]


if __name__ == "__main__":
    args = wrapper.arguments(__doc__.split("\n")[0], "--agentdojo").parse_args()
    wrapper.main(Banking(args.model, args.model_url), args)
