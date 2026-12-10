"""Tests unitaires des workflows Caido installés par PenForge.

- caido_workflows : structure des graphes, reporter unique, contrôles couverts par CONTROL_INFO.
- CaidoClient.ensure_workflows : création des absents, mise à jour des divergents, refus isolés.

Lancer : python3 -m unittest tests/test_caido_workflows.py -v
(depuis le venv du projet où `penforge` est installé).
"""

import re
import unittest
from unittest import mock

from penforge.pentest import caido
from penforge.pentest.caido_workflows import ACTIVE_NAMES, CONTROL_INFO, DEFINITIONS, REPORTER


def _node_ids(definition):
    return {node["id"] for node in definition["graph"]["nodes"]}


def _js_code(definition):
    for node in definition["graph"]["nodes"]:
        if node["definition_id"] == "caido/http-code-js":
            return next(i["value"]["data"] for i in node["inputs"] if i["alias"] == "code")
    return None


class DefinitionStructureTest(unittest.TestCase):
    def test_names_are_prefixed_and_unique(self):
        names = [d["name"] for d in DEFINITIONS]
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            self.assertTrue(name.startswith("penforge-"), name)

    def test_stays_within_caido_limit_of_seven_workflows(self):
        self.assertLessEqual(len(DEFINITIONS), 7)

    def test_kinds_are_valid_caido_workflow_kinds(self):
        for definition in DEFINITIONS:
            self.assertIn(definition["kind"], {"passive", "convert", "active"}, definition["name"])

    def test_edges_reference_existing_nodes(self):
        for definition in DEFINITIONS:
            ids = _node_ids(definition)
            for edge in definition["graph"]["edges"]:
                self.assertIn(edge["source"]["node_id"], ids, definition["name"])
                self.assertIn(edge["target"]["node_id"], ids, definition["name"])

    def test_data_refs_point_to_existing_aliases(self):
        for definition in DEFINITIONS:
            aliases = {node["alias"] for node in definition["graph"]["nodes"]}
            for node in definition["graph"]["nodes"]:
                for item in node["inputs"]:
                    value = item["value"]
                    if value["kind"] != "ref":
                        continue
                    source_alias = re.fullmatch(r"\$([a-z_]+)\.[a-z_]+", value["data"]).group(1)
                    self.assertIn(source_alias, aliases, f"{definition['name']} : {value['data']}")

    def test_ids_are_stable_uuids(self):
        ids = [d["id"] for d in DEFINITIONS]
        self.assertEqual(len(ids), len(set(ids)))
        for definition in DEFINITIONS:
            self.assertRegex(definition["id"], r"^[0-9a-f-]{36}$")

    def test_javascript_nodes_carry_code_and_request_input(self):
        for definition in DEFINITIONS:
            for node in definition["graph"]["nodes"]:
                if node["definition_id"] != "caido/http-code-js":
                    continue
                aliases = {item["alias"]: item["value"] for item in node["inputs"]}
                self.assertEqual(aliases["code"]["kind"], "string")
                self.assertTrue(aliases["code"]["data"].strip(), definition["name"])
                self.assertIn("request", aliases)

    def test_all_findings_use_the_workflow_reporter(self):
        for definition in DEFINITIONS:
            code = _js_code(definition)
            if code is None:
                continue
            self.assertIn(f'const REPORTER = "{REPORTER}";', code, definition["name"])
            self.assertNotIn('reporter: "penforge"', code, definition["name"])

    def test_literal_dedupe_controls_have_severity(self):
        for definition in DEFINITIONS:
            code = _js_code(definition)
            if code is None:
                continue
            for control in re.findall(r"penforge:([a-z][a-z-]*):", code):
                self.assertIn(control, CONTROL_INFO, f"{definition['name']} : {control}")

    def test_active_names_are_active_definitions(self):
        by_name = {d["name"]: d for d in DEFINITIONS}
        for name in ACTIVE_NAMES:
            self.assertEqual(by_name[name]["kind"], "active", name)


class EnsureWorkflowsTest(unittest.TestCase):
    def _client(self, existing):
        """`existing` : {nom: definition} déjà présentes dans Caido."""
        client = caido.CaidoClient("http://localhost:8081", "pat")
        client._ensure_token = mock.Mock()
        workflows = [{"id": f"id-{n}", "name": n, "definition": d} for n, d in existing.items()]

        def fake_graphql(query, variables=None, authenticated=False):
            if "createWorkflow" in query:
                return {"createWorkflow": {"workflow": {"id": "new"}, "error": None}}
            if "updateWorkflow" in query:
                return {"updateWorkflow": {"workflow": {"id": variables["id"]}, "error": None}}
            return {"workflows": workflows}
        client._graphql = mock.Mock(side_effect=fake_graphql)
        return client

    def _mutations(self, client, marker):
        return [c for c in client._graphql.call_args_list if marker in c.args[0]]

    def test_creates_only_missing_workflows(self):
        client = self._client({DEFINITIONS[0]["name"]: DEFINITIONS[0]})
        created, updated, refused = client.ensure_workflows(DEFINITIONS)
        self.assertEqual(created, [d["name"] for d in DEFINITIONS[1:]])
        self.assertEqual(updated, [])
        self.assertEqual(refused, [])

    def test_no_mutation_when_all_identical(self):
        client = self._client({d["name"]: d for d in DEFINITIONS})
        self.assertEqual(client.ensure_workflows(DEFINITIONS), ([], [], []))
        self.assertEqual(self._mutations(client, "createWorkflow"), [])
        self.assertEqual(self._mutations(client, "updateWorkflow"), [])

    def test_updates_divergent_definition(self):
        outdated = dict(DEFINITIONS[0], description="ancienne version")
        client = self._client({DEFINITIONS[0]["name"]: outdated})
        created, updated, refused = client.ensure_workflows(DEFINITIONS[:1])
        self.assertEqual(created, [])
        self.assertEqual(updated, [DEFINITIONS[0]["name"]])
        update_calls = self._mutations(client, "updateWorkflow")
        self.assertEqual(len(update_calls), 1)
        self.assertEqual(update_calls[0].args[1]["id"], f"id-{DEFINITIONS[0]['name']}")
        self.assertEqual(update_calls[0].args[1]["input"]["definition"], DEFINITIONS[0])

    def test_refused_creation_does_not_block_others(self):
        client = self._client({})
        refused_name = DEFINITIONS[0]["name"]

        def fake_graphql(query, variables=None, authenticated=False):
            if "createWorkflow" not in query:
                return {"workflows": []}
            name = variables["input"]["definition"]["name"]
            if name == refused_name:
                return {"createWorkflow": {"workflow": None, "error": {"__typename": "PermissionDeniedUserError"}}}
            return {"createWorkflow": {"workflow": {"id": "x"}, "error": None}}
        client._graphql = mock.Mock(side_effect=fake_graphql)
        created, updated, refused = client.ensure_workflows(DEFINITIONS)
        self.assertEqual(refused, [(refused_name, "PermissionDeniedUserError")])
        self.assertEqual(created, [d["name"] for d in DEFINITIONS[1:]])
        self.assertEqual(updated, [])


if __name__ == "__main__":
    unittest.main()
