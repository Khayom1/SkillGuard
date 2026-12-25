# SkillGuard: inicio rápido

SkillGuard realiza análisis estático sin conexión de las habilidades de agentes de IA. Esta guía describe la interfaz actual de línea de comandos (CLI), que está en inglés.

## Probar el ejemplo incluido

Usa una copia local del código fuente revisado. Se recomienda una versión de Node.js 22 con las actualizaciones de seguridad vigentes. Para probar este ejemplo no hace falta instalar el comando globalmente, descargar dependencias ni usar una clave de API.

Desde la raíz de la copia local, consulta la versión y la ayuda, y analiza el [ejemplo inofensivo incluido](examples/safe-skill/SKILL.md):

```bash
node src/cli.js --version
node src/cli.js --help
node src/cli.js examples/safe-skill --format json
```

Los ejemplos de la ayuda usan el nombre del comando instalado, `skillguard`. Si trabajas desde la copia del código fuente, usa `node src/cli.js` en su lugar.

En el ejemplo incluido, el código de salida esperado es `0`. El informe JSON contiene los siguientes campos en `summary`:

| Campo (sin traducir) | Valor esperado | Significado |
| --- | --- | --- |
| `filesScanned` | `1` | Un archivo analizado |
| `complete` | `true` | Análisis completo |
| `skipped` | `0` | Ningún archivo omitido |
| `findings` | `0` | Ningún hallazgo |

Esto comprueba que la CLI funciona con el ejemplo incluido; no certifica otras habilidades. El análisis estático de SkillGuard es heurístico. Un informe sin hallazgos no demuestra que una habilidad sea segura. Si `complete` es `false`, el informe corresponde a un análisis incompleto.

## Guardar un informe en un archivo

De forma predeterminada, el informe se escribe en la salida estándar. Para guardarlo en un archivo, puedes usar `--output` como alternativa. Elige un nombre nuevo si quieres conservar un informe anterior.

```bash
node src/cli.js examples/safe-skill --format json --output review.json
```

Una ruta relativa se interpreta desde el directorio de trabajo actual, no desde el directorio analizado. Cuando el ejemplo termina correctamente con `--output`, el informe queda en el archivo indicado; no se imprime otra confirmación. Comprueba que el archivo exista antes de moverlo o compartirlo.

## Estado del código fuente

El nombre del paquete en [package.json](package.json) es `skillguard-ai`. La versión del código fuente de esta copia es `0.3.0`. Registra el identificador del commit revisado junto con los resultados. La versión del código fuente no confirma que exista una publicación en npm ni una versión publicada en GitHub.
