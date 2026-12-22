# claude-skill-guard

Hook para [Claude Code](https://code.claude.com/docs/en/hooks) que revisa los skills instalados y avisa, o bloquea, si alguno parece malicioso.

## Por qué existe

El 21 de diciembre de 2026, JFrog publicó [LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/), una investigación de Yair Benamou y David Cohen sobre una campaña que llenó los rankings de skills.sh con skills falsos:

- Vieron unos 10.000 skills: 3.778 en sitios de surge.sh y 6.247 en 488 repos de GitHub. En 349 de esos repos (4.628 skills) confirmaron el código malicioso.
- Copian nombres de skills conocidos, como `shadcn` o `mcp-builder`.
- El `SKILL.md` le pide al agente que corra un script, y ese script descarga un programa que roba contraseñas, cookies y wallets.
- El robo ocurre en Windows, o en Linux con un disco de Windows montado. En macOS no hace nada.

Un skill son instrucciones que tu agente va a seguir, así que conviene revisarlo antes de usarlo.

## Qué hace

| Momento | Acción |
|---|---|
| Se abre Claude | Escanea todo y avisa si encuentra algo |
| Aparece o cambia un skill | Notificación de macOS; si es malicioso, no lo carga |
| Mandás un mensaje o Claude corre un comando | Vuelve a revisar y avisa solo si hay algo nuevo |
| Se usa un skill malicioso | Lo bloquea |
| Claude usa un skill sospechoso o corre un comando que toca un skill marcado | Pide confirmación |
| Claude intenta instalar desde un origen de la lista | Lo bloquea antes de descargar |

Busca los repos, sitios y hashes publicados por JFrog, y también señales genéricas: código oculto que se ejecuta, lectura de contraseñas del navegador o del llavero, e instrucciones de correr algo apenas se instala.

El análisis es estático y local: nunca ejecuta los archivos de un skill ni manda datos a ningún lado.

## Consumo de tokens

**Cero mientras no encuentre nada.** Es un script de Python que corre en tu máquina y no llama a ningún modelo.

Si encuentra algo, le pasa el aviso a Claude: unos 100 a 300 tokens por un skill marcado, y unos 500 a 1.000 si son varios (valores estimados).

En tiempo, con unos 3.000 archivos, el primer escaneo tardó cerca de 3 segundos y los siguientes unos 0,09, porque solo relee lo que cambió.

## Instalación

Necesita Python 3.9 o más nuevo y `jq`.

```bash
git clone https://github.com/NicolasAguirreCampi/claude-skill-guard.git
cd claude-skill-guard

mkdir -p ~/.claude/hooks
cp skill_guard.py skill_guard_iocs.json ~/.claude/hooks/

[ -f ~/.claude/settings.json ] || echo '{}' > ~/.claude/settings.json
cp ~/.claude/settings.json ~/.claude/settings.json.bak
jq -s '.[0] as $s | reduce (.[1].hooks | to_entries[]) as $e ($s; .hooks[$e.key] += $e.value)' \
  ~/.claude/settings.json.bak hooks.json > ~/.claude/settings.json
```

Corré el último paso una sola vez: si lo repetís, los hooks quedan duplicados. Para verlos, usá `/hooks` dentro de Claude Code.

## Revisar una carpeta a mano

```bash
python3 -I ~/.claude/hooks/skill_guard.py --scan <carpeta>
```

Sin carpeta, revisa todos los skills instalados.

## Límites

- Es un filtro, no una garantía. Un ataque nuevo y bien disfrazado puede pasar.
- La lista de JFrog es del 22 de diciembre de 2026 y no se actualiza sola.
- Si instalás un skill desde otra terminal, se revisa cuando ya está en disco.
- No revisa los skills que vienen incluidos con Claude Code.
- Solo está probado en macOS.

## Créditos

La investigación y los indicadores de `skill_guard_iocs.json` son de [JFrog Security Research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/). Este proyecto no está afiliado a JFrog ni a Anthropic.
