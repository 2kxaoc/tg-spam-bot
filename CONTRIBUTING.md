# Как помочь проекту

- Нашли спам, который бот пропускает, или ложное срабатывание — откройте issue с текстом сообщения.
  **Уберите из примера настоящие имена, логины, телефоны, ссылки и id** — замените их выдуманными.
- Pull request: одна правка — один PR, с тестом в `test_spam_filter.py` или `test_bot_flow.py`.
  Перед отправкой: `python -m unittest`.
- Никогда не добавляйте в коммиты `.env`, папку `data/`, логи и реальные переписки.

Contributions are welcome: open an issue with an anonymised example, or a PR with a test. Run `python -m unittest`.
