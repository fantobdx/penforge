# Rapport de synthèse IA — {{ scan.domain }}

Scan terminé : {{ scan.finished_at or "en cours" }}
Rapport généré automatiquement par Claude à partir des résultats du scan.

## Résumé exécutif

{{ report.executive_summary or "Non disponible." }}

{% if report.findings_narrative %}
## Analyse des findings

{% for item in report.findings_narrative %}
### {{ item.n }}. [{{ item.severity|capitalize }}] {{ item.title }}

```yaml
{{ item.fiche }}
```
{% if item.screenshot_data %}
Preuve visuelle : ![Capture : {{ item.title }}]({{ item.screenshot_data }})
{% endif %}
{% endfor %}
{% endif %}
{% if report.lessons %}
## À retenir

{% for lesson in report.lessons %}
### {{ lesson.concept }}

{{ lesson.explanation }}

{% endfor %}
{% endif %}
## Plan de remédiation

{{ report.remediation_plan or "Non disponible." }}

## Conclusion

{{ report.conclusion or "Non disponible." }}
