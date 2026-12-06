# Workflow Trust Auditor

Una herramienta local para revisar límites de confianza en GitHub Actions. Sigue campos seleccionados de eventos a través de workflows reutilizables locales y muestra dónde terminan interpolados en un script.

También revisa referencias mutables, permisos amplios, runners propios y determinadas combinaciones de checkout, descarga de artefactos y ejecución. Cada resultado contiene archivo, línea, contexto de llamada, evidencia y una orientación de corrección.

## Prueba rápida

```bash
python -m pip install .
workflow-trust examples/risky --format html --output report.html
workflow-trust examples/hardened --fail-on medium
```

El primer ejemplo tiene configuraciones riesgosas sintéticas; el segundo muestra una versión corregida. El analizador no ejecuta ninguno de los workflows. La instalación puede descargar dependencias; el análisis no usa la red.

La salida HTML permite buscar y filtrar. JSON conserva los datos estructurados y SARIF incluye las rutas de evidencia. `--baseline` compara contra un informe revisado y `--fail-on high` permite bloquear hallazgos nuevos de prioridad alta.

Salidas: `0` análisis completado dentro del alcance, `1` umbral configurado activado, `2` error o análisis incompleto. Ninguna salida certifica que un workflow sea seguro.

No verifica permisos reales de GitHub, existencia de secretos, aprobaciones de entornos, políticas OIDC en la nube ni condiciones arbitrarias. Consulta [el modelo y sus límites](analysis.md). Para contribuir, aporta un ejemplo sintético riesgoso y otro corregido.
