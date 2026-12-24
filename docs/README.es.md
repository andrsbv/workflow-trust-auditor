# Workflow Trust Auditor · Español

Una herramienta local para revisar límites de confianza en GitHub Actions. La versión **0.2.0** sigue campos de eventos a través de workflows reutilizables y **acciones compuestas locales**, incluidas llamadas anidadas. Cada resultado conserva archivo, línea, contexto de llamada y evidencia.

[**Explorar el caso antes/después →**](https://andrsbv.github.io/andrsbv/demos/workflow-trust-casebook/index.html)

El caso sigue un título de pull request a través de cuatro archivos y tres llamadas. La variante inicial introduce el valor en el código del script; la corregida lo entrega mediante una variable de entorno y la usa entre comillas. Los informes se generan con el analizador real a partir de ejemplos sintéticos: **un candidato antes, cero después y un identificador previo resuelto**. La página no ejecuta workflows.

```bash
python -m pip install .
workflow-trust examples/composite/risky --format json --output antes.json
workflow-trust examples/composite/hardened --baseline antes.json --format html --output despues.html
python scripts/build_casebook.py --check
```

También revisa referencias mutables, permisos amplios, runners propios y determinadas combinaciones de checkout, descarga de artefactos y ejecución. El contexto del evento y los permisos declarados se conservan al entrar en una acción compuesta; sus inputs se mantienen separados de los de otras llamadas.

HTML permite buscar y filtrar; JSON conserva los datos y SARIF incluye rutas de evidencia. `--baseline` compara con un informe revisado y `--fail-on high` activa un control de hallazgos nuevos. La instalación puede descargar dependencias; el análisis funciona sin red.

Salidas: `0` análisis completado dentro del alcance, `1` umbral configurado activado, `2` error o cobertura incompleta. Rutas fuera del repositorio, enlaces simbólicos, metadatos ambiguos, ciclos y acciones locales no compatibles producen cobertura incompleta. Solo se abren metadatos de acciones alcanzadas por llamadas compatibles.

Usa como referencia el JSON original de un análisis completo. Si contiene claves repetidas, una versión de esquema distinta del entero `1` o identificadores de hallazgo que no sean cadenas de 64 caracteres hexadecimales en minúsculas, el programa devuelve `2` y conserva el informe anterior, incluso con `--force`.

Para actualizar un informe existente, usa `--output informe.json --format json --force` en una carpeta propia con permisos de escritura. El programa escribe y sincroniza un archivo temporal antes de reemplazar el informe. Si falla la escritura, conserva la versión anterior. Los demás enlaces duros siguen apuntando al contenido anterior. En POSIX, solo el propietario puede leer el archivo nuevo.

La [integración continua](https://github.com/andrsbv/workflow-trust-auditor/actions/workflows/ci.yml) cubre Python 3.11–3.14. Ninguna salida certifica que un workflow sea seguro. No se resuelven condiciones arbitrarias, outputs, escrituras dinámicas a `GITHUB_ENV`, código de acciones remotas ni la revisión que realmente se ejecutará después de un checkout. Consulta [el modelo](analysis.md), [el caso reproducible](composite-casebook.md) y [las comprobaciones realizadas](verification.md).

## Retomar una revisión

Abre la [cola de revisión](https://andrsbv.github.io/andrsbv/demos/workflow-trust-auditor.html), marca un hallazgo con **Reviewed** y activa **Pending only** para ver lo que te falta. **Save checklist** descarga tus marcas. Cuando vuelvas a abrir el mismo informe, elige **Load checklist** para recuperarlas.

El archivo guarda un identificador del formato, un resumen SHA-256 del informe y las marcas. La página rechaza archivos de otro informe y conserva lo que ya marcaste. La lista sirve para organizar tu revisión personal. Los resultados del análisis y de integración continua se mantienen intactos.
