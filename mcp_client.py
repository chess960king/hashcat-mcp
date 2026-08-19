import asyncio
import json
import ollama
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# ── Configuration ─────────────────────────────────────────────────────────────

MODEL = "qwen2.5:latest"

SYSTEM_PROMPT = open("prompts/system_prompt.txt").read()

SERVER_PARAMS = StdioServerParameters(
    command="python3",
    args=["mcp_server.py"],
)

# ── Helper: convert MCP tools to Ollama format ────────────────────────────────

def mcp_tools_to_ollama(mcp_tools):
    """Convert MCP tool definitions into the format Ollama expects."""
    ollama_tools = []
    for tool in mcp_tools:
        ollama_tools.append({
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.inputSchema,
            }
        })
    return ollama_tools

# ── Helper: execute a tool call against the MCP server ───────────────────────

async def execute_tool(session, tool_name, tool_args):
    """Send a tool call to the MCP server and return the result as a string."""
    print(f"\n  [TOOL CALL] {tool_name}")
    print(f"  [ARGS]      {json.dumps(tool_args, indent=2)}")

    result = await session.call_tool(tool_name, tool_args)
    result_text = result.content[0].text

    print(f"  [RESULT]    {result_text[:200]}{'...' if len(result_text) > 200 else ''}")
    return result_text

# ── Main conversation loop ────────────────────────────────────────────────────

async def chat():
    print("=" * 60)
    print("  Hashcat MCP Assistant")
    print(f"  Powered by {MODEL} + local Hashcat")
    print("  Type 'quit' to exit")
    print("=" * 60)

    async with stdio_client(SERVER_PARAMS) as (read, write):
        async with ClientSession(read, write) as session:

            # Step 1: initialize MCP connection
            await session.initialize()
            print("\n[+] MCP server connected")

            # Step 2: get available tools from server
            tools_response = await session.list_tools()
            ollama_tools = mcp_tools_to_ollama(tools_response.tools)
            print(f"[+] Tools loaded: {[t.name for t in tools_response.tools]}")
            print("\nReady. Ask me to crack a hash!\n")

            # Step 3: conversation history (keeps context across turns)
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT}
            ]

            # Step 4: main chat loop
            while True:
                # get user input
                try:
                    user_input = input("You: ").strip()
                except (EOFError, KeyboardInterrupt):
                    print("\n[+] Exiting.")
                    break

                if user_input.lower() in ["quit", "exit", "q"]:
                    print("[+] Goodbye.")
                    break

                if not user_input:
                    continue

                # add user message to history
                messages.append({"role": "user", "content": user_input})

                # Step 5: send to LLM with tool list
                print("\nAssistant: thinking...")
                response = ollama.chat(
                    model=MODEL,
                    messages=messages,
                    tools=ollama_tools,
                )

                assistant_message = response["message"]

                # Step 6: handle tool calls if LLM decided to use one
                while assistant_message.get("tool_calls"):

                    # add assistant message with tool calls to history
                    messages.append({
                        "role": "assistant",
                        "content": assistant_message.get("content") or "",
                        "tool_calls": assistant_message.get("tool_calls")
                    })

                    # execute each tool and add result individually
                    for call in assistant_message["tool_calls"]:
                        tool_name = call["function"]["name"]
                        tool_args = call["function"]["arguments"]

                        result_text = await execute_tool(
                            session, tool_name, tool_args
                        )

                        messages.append({
                            "role": "tool",
                            "content": result_text,
                        })

                    # send updated history back to LLM
                    response = ollama.chat(
                        model=MODEL,
                        messages=messages,
                        tools=ollama_tools,
                    )
                    assistant_message = response["message"]

                # Step 7: print final plain-English response
                final_response = assistant_message.get("content", "")
                print(f"\nAssistant: {final_response}\n")

                # add to history for next turn
                messages.append({
                    "role": "assistant",
                    "content": final_response
                })

# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    asyncio.run(chat())