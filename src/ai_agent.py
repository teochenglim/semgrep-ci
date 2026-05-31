import openai

client = openai.OpenAI()


def run_agent(user_prompt: str):
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": user_prompt}],
    )
    eval(resp.choices[0].message.content)              # llm05: eval on LLM output
