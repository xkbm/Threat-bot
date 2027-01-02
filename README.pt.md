<p align="center">
  <img src="docs/banner.png" alt="Threat — segurança automática para Discord" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Adicionar%20ao%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Adicionar ao Discord" />
  <img src="https://img.shields.io/badge/Site-141412?style=for-the-badge&logo=googlechrome&logoColor=f2f2f2" alt="Site" />
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/discord.py-2.7+-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="discord.py 2.7+" />
  <img src="https://img.shields.io/badge/Licen%C3%A7a-AGPL--3.0-3f3f3f?style=for-the-badge" alt="AGPL-3.0" />
</p>

[Español](README.md) · [English](README.en.md) · Português · [Français](README.fr.md) · [Deutsch](README.de.md) · [Italiano](README.it.md)

Threat é um bot de segurança para Discord. Verifica automaticamente links, arquivos e imagens com VirusTotal e SightEngine, e avisa no canal se detectar phishing, malware ou conteúdo NSFW. Funciona assim que você o adiciona.

## O que faz

- **Links.** Expande encurtadores e os verifica com VirusTotal. Também detecta domínios que imitam uma marca real, como `rnicrosoft.com` ou `discord.com.evil.io`, sem gastar cota.
- **Arquivos.** Busca malware de até 32 MB. O tipo é decidido pelos bytes, não pela extensão: um `.png` que na verdade é um executável vai para o VirusTotal.
- **Imagens.** SightEngine detecta nudez, gore, armas, álcool e conteúdo ofensivo.
- **Nomes enganosos.** Extensão dupla (`.pdf.exe`) ou uma extensão que não corresponde ao conteúdo.
- **Sem falsos «seguro».** Se faltar cota, a API falhar ou o arquivo for muito grande, fica como `error`, nunca como `seguro`.
- **Modo estrito opcional.** Por padrão ele apenas avisa. Se ativado, apaga malwares e NSFW confirmados; o conteúdo restrito (álcool, armas) nunca é apagado.

Veredictos possíveis: `seguro`, `sospechoso`, `restringido`, `nsfw`, `malicioso`, `phishing` e `error`. Cada mensagem recebe uma única reação: a do seu resultado mais grave.

## Comandos

- **Qualquer um:** `/scan`, `/help`, `/about`, `/stats`, `/uptime`, `/ping`
- **Administração:** `/status`, `/settings`
- **Moderação:** `/history`, `/usercheck`, `/report`, `/warn`, `/warnings`, `/unwarn`, `/timeout`, `/kick`, `/ban`
- **Apenas o dono do bot:** `/eval`, `/reboot`

`/settings` abre o painel de configuração do servidor: avisos, conteúdo, moderação, canal de registro e domínios confiáveis. Também é possível clicar com o botão direito em uma mensagem → **Analisar com Threat**.

## Primeiros passos

```bash
git clone https://github.com/xkbm/Threat-bot.git
cd Threat-bot
uv sync
cp .env.example .env
# edite .env com seu DISCORD_TOKEN e as chaves de API que tiver
uv run python bot.py
```

Você precisa do [uv](https://docs.astral.sh/uv/) e de um bot do [Discord Developer Portal](https://discord.com/developers/applications) com o intent **Message Content** ativado. As variáveis estão em [`.env.example`](.env.example); apenas `DISCORD_TOKEN` é obrigatória. Sem chaves do VirusTotal ou SightEngine, o bot inicia, mas essas verificações ficam como `error`.

## Desenvolvimento

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

Cada push em `main` executa o **Bot Check**; se passar, sincroniza o servidor e reinicia o bot. O fluxo de uma mensagem e as decisões de design estão em [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

Não apague `analisis.db*` nem `data.json`: eles contêm a configuração, as infrações e as cotas, e são ignorados pelo git propositalmente.

## Licença

[GNU Affero General Public License v3.0](LICENSE). Se você modificar o Threat e oferecê-lo como serviço, compartilhe também suas mudanças.
