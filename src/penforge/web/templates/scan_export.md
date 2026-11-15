# Rapport de pentest — {{ scan.domain }}

Démarré : {{ scan.started_at }} — Terminé : {{ scan.finished_at or "en cours" }}
Priorité : {{ priority_choices[scan.priority] }}

## Résumé exécutif

- Étapes réussies (OK) : {{ scan.ok_count if scan.ok_count is not none else "-" }}
- Étapes en échec (FAIL) : {{ scan.fail_count if scan.fail_count is not none else "-" }}
- Étapes sautées (SKIP) : {{ scan.skip_count if scan.skip_count is not none else "-" }}
- Findings : {% if findings_by_severity %}{% for sev, items in findings_by_severity.items() %}{{ items|length }} {{ sev }}{{ ", " if not loop.last }}{% endfor %}{% else %}aucun{% endif %}

{% if findings_by_severity %}
## Findings

{% for sev, items in findings_by_severity.items() %}
### {{ sev|capitalize }} ({{ items|length }})

{% for f in items %}
- **{{ f.title }}** (étape : {{ f.step_id }})
  {% if f.detail %}- Détail : {{ f.detail }}
  {% endif %}{% if f.recommendation %}- Recommandation : {{ f.recommendation }}
  {% endif %}
{% endfor %}
{% endfor %}
{% endif %}

## Étapes ({{ steps|length }})

{% for step in steps %}
- [{{ step.status }}] {{ step.label }}{% if step.note %} — {{ step.note }}{% endif %}
{% endfor %}
