# mostik-catalog

Каталог проверенных плагинов [Мостика](https://github.com/mostik-dev/Mostik). Отсюда Мостик берёт подписанный список
плагинов, которые можно ставить из каталога: их версии, с какими версиями Мостика они работают и что отозвано. Плагины
не из каталога по-прежнему ставятся из файла, с пометкой «Не проверен».

## Как это устроено

- `plugins/<id>.toml`: по файлу на плагин. Репозиторий, файл модуля, ключ издателя и принятые версии, каждая закреплена
  коммитом тега и SHA-256 модуля.
- `revoked.toml`: отозванные модули и ключи издателей.
- PR в `main`: CI проверяет каждый модуль, как Мостик при установке, и пишет в сводку прогона, что меняется: новые
  плагины и версии, добавленные права, ссылку на код между версиями. Слияние PR и есть одобрение.
- После слияния (и раз в неделю): модули копируются в релизы этого репозитория (тег `<id>-<версия>`), `catalog.json`
  подписывается ключом каталога и выкладывается на Pages:
  `https://mostik-dev.github.io/mostik-catalog/catalog.json` и `catalog.json.minisig`.

Каталог закрепляет хэш, поэтому неважно, откуда скачан модуль: подменённый файл не совпадёт. Копия в релизах нужна,
чтобы удалённый автором релиз не ломал установку.

## Добавить плагин или версию

Что нужно в репозитории плагина:

1. Манифест называет издателя: `publisher: Some("RW…".into())`, вторая строка его `minisign.pub`. Ключ создаётся один
   раз: `minisign -G -W -p minisign.pub -s minisign.key`. Секретный ключ кладётся в секрет `MINISIGN_KEY` репозитория,
   для плагинов mostik-dev это общий секрет организации.
2. Релиз с тегом `vX.Y.Z` (версия манифеста) содержит модуль и его подпись `<модуль>.minisig`.
3. Модуль собран workflow самого репозитория из коммита тега и аттестован. Собрать его можно по тегу или на ветке, а
   тег поставить потом: CI каталога сверяет аттестацию с коммитом тега. Задача релиза при сборке по тегу:

```yaml
  release:
    if: startsWith(github.ref, 'refs/tags/v')
    needs: build
    runs-on: ubuntu-24.04
    permissions:
      contents: write
      id-token: write
      attestations: write
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: mostik-plugin-mcp
      - name: Sign
        env:
          MINISIGN_KEY: ${{ secrets.MINISIGN_KEY }}
        run: |
          sudo apt-get update && sudo apt-get install -y --no-install-recommends minisign
          printf '%s\n' "$MINISIGN_KEY" > "$RUNNER_TEMP/minisign.key"
          minisign -S -s "$RUNNER_TEMP/minisign.key" -m mostik_plugin_mcp.wasm
      - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2
        with:
          subject-path: mostik_plugin_mcp.wasm
      - name: Release
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh release create "$GITHUB_REF_NAME" mostik_plugin_mcp.wasm mostik_plugin_mcp.wasm.minisig \
            --repo "$GITHUB_REPOSITORY" --title "$GITHUB_REF_NAME" --generate-notes
```

4. Лицензия позволяет распространять модуль: каталог хранит его копию.

Потом здесь:

```bash
cargo run -- add mostik-dev/mostik-plugin-mcp v1.0.1 --asset mostik_plugin_mcp.wasm --official
```

`add` скачивает модуль и подпись из релиза, проверяет их и дописывает версию в `plugins/<id>.toml` (новому плагину
создаёт файл). Для известного репозитория `--asset` не нужен; `--official` только для плагинов mostik-dev. Остаётся
открыть PR.

## Что проверяется

- Запись: ID как в Мостике и в имени файла, `owner/name` репозитория, версии от старой к новой, каждая новее прежней.
- Модуль: SHA-256 как в записи, подпись ключом издателя записи, проверки `mostik-plugin-host` (размер, импорты и
  экспорты, контракт, манифест на обоих языках, правила имён), ID, версия и издатель манифеста как в записи.
- PR: принятая версия не меняется (новый модуль это новая версия), файл модуля плагина тот же; новый модуль
  аттестован (`gh attestation verify` с коммитом записи). Смена ключа издателя или репозитория отмечается в
  сводке.
- Имена плагинов не повторяются.

## plugins/&lt;id&gt;.toml

```toml
id = "agents.mcp"                       # ID плагина, как в манифесте и имени файла
repo = "mostik-dev/mostik-plugin-mcp"   # его репозиторий на GitHub
asset = "mostik_plugin_mcp.wasm"        # файл модуля в релизах; подпись <asset>.minisig рядом
publisher = "RW…"                       # ключ издателя, как в манифесте
official = true                         # от разработчиков Мостика

[[release]]
tag = "v1.0.0"                          # v и версия манифеста
commit = "…"                            # коммит тега, когда версию приняли
sha256 = "…"                            # SHA-256 модуля
added = "2026-12-03"                    # день, когда приняли
# mostik = "0.9.0"                      # наименьшая версия Мостика, если мало контракта
```

## catalog.json

То, что читает Мостик:

```jsonc
{
  "format": 1,                          // растёт только при несовместимом изменении
  "sequence": 1796000000,               // время подписи в секундах: только растёт
  "generated": "2026-12-03T00:53:20Z",
  "expires": "2027-01-02T00:53:20Z",    // через 30 дней; каталог переподписывается каждую неделю
  "plugins": [{
    "id": "agents.mcp",
    "name": { "ru": "MCP для агентов", "en": "MCP for agents" },
    "summary": { "ru": "…", "en": "…" },
    "publisher": "RW…",
    "publisher_id": "XXXX XXXX …",      // отпечаток ключа, как его показывает Мостик
    "official": true,
    "repo": "https://github.com/mostik-dev/mostik-plugin-mcp",
    "icon": { "path": "icons/<sha256>.png", "sha256": "…" },
    "releases": [{                      // от новой к старой
      "version": "1.0.0",
      "tag": "v1.0.0",
      "commit": "…",
      "api": 4,                         // mostik_api_version модуля
      "mostik": "0.9.0",                // только если задан
      "sha256": "…",
      "size": 843442,
      "url": "https://github.com/mostik-dev/mostik-catalog/releases/download/agents.mcp-1.0.0/mostik_plugin_mcp.wasm",
      "source": "https://github.com/mostik-dev/mostik-plugin-mcp/releases/download/v1.0.0/mostik_plugin_mcp.wasm",
      "minisig": "untrusted comment: …\n…",
      "permissions": ["tools", "read_chats", "send_messages", "drafts", "ask_access"],
      "added": "2026-12-03"
    }]
  }],
  "revoked": [{ "sha256": "…", "reason": "…" }, { "publisher": "RW…", "reason": "…" }]
}
```

Что делает с ним Мостик: проверяет подпись вшитым ключом каталога, не берёт каталог с `sequence` меньше уже виденного
и не ставит из просроченного. Из плагина берёт новейшую версию с `api` в своём диапазоне и `mostik` не новее себя,
скачивает `url`, сверяет SHA-256 и ставит как из файла (подпись `minisig`, окно согласия); ID, версия, права и
издатель модуля должны совпасть с каталогом. Отозванное выключает. Неизвестные поля пропускает.

## Отзыв

Строка в `revoked.toml` (там же образец) по хэшу модуля или по ключу издателя. Отозванное уходит из `plugins` каталога и
попадает в `revoked`; запись плагина в `plugins/` остаётся для истории.

## Настройка репозитория

Один раз, в настройках GitHub:

1. Ключ каталога: `minisign -G -p catalog.pub -s catalog.key`. `catalog.pub` в корень репозитория. `catalog.key` в
   менеджер паролей, вне репозитория: без него каталог не переподписать.
2. Settings, раздел Environments, окружение `catalog`: Deployment branches только `main`; секреты `CATALOG_SIGNING_KEY` (текст
   `catalog.key`) и `CATALOG_SIGNING_PASSWORD` (его пароль).
3. Settings, раздел Pages: в Source выбрать GitHub Actions.
4. Settings, раздел Rules: в `main` только через PR, с обязательной проверкой `check` из CI.
5. Открытый ключ из `catalog.pub` вшивается в Мостик.

## Сборка

```bash
cargo test
cargo run -- check                      # все записи и модули
cargo run -- check --base origin/main   # и отчёт о том, что меняется: work/report.md
cargo run -- build                      # site/catalog.json; подписывает, если задан CATALOG_SIGNING_KEY
```

Модули и отчёты лежат в `work/`, собранный каталог в `site/`.
