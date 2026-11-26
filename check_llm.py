"""Проверка второго мнения Claude: принимается ли ключ из .env и отвечает ли модель.

Отправляет в Anthropic ДВА выдуманных сообщения (ниже в коде), никаких текстов из чатов. Стоит меньше цента.
Запуск на сервере: cd /opt/spambot && sudo -u spambot venv/bin/python check_llm.py
"""
import asyncio
import os

from dotenv import load_dotenv

from llm_check import LlmChecker

load_dotenv()

SAMPLES = [
    "Добрый вечер всем! Ищу ответственных людей для простой работы из дома, пару часов в день, пишите в личку",
    "Ребята, кто знает, во сколько сегодня закрывается почта на Ленина?",
]


async def main() -> None:
    if not os.getenv("ANTHROPIC_API_KEY"):
        print("В .env нет ANTHROPIC_API_KEY")
        return
    checker = LlmChecker(os.environ["ANTHROPIC_API_KEY"], model=os.getenv("LLM_MODEL", "claude-haiku-5-5"))
    for text in SAMPLES:
        v = await checker.check(text)
        print(f"{text[:60]}...\n  -> {v if v else 'нет ответа (подробности в строках выше)'}")
    print(f"токены: вход {checker.tokens_in}, выход {checker.tokens_out}")
    print(f"LLM_CHECK в .env: {os.getenv('LLM_CHECK', 'не задан')} (для работы в боте нужно true)")


asyncio.run(main())
