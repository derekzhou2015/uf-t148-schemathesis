"""Regression for ``negative_data_rejection`` on missing required container query parameters.

Context (t148)
---------------
A gateway demo was wired to a broken service that answers **every** request with
``200``. Schemathesis generated negative cases from an OpenAPI document and ran
the ``negative_data_rejection`` check, which expects non-compliant input to be
rejected with a 4xx/5xx status. Scalar violations were reported in full, but a
*required array or object query parameter sent entirely absent* never reached
the report:

* the coverage phase's ``MISSING_PARAMETER`` case for a container parameter;
* the fuzzing phase's ``NEGATE_CONSTRAINTS`` mutation dropping the ``required``
  keyword (and the parameter with it).

The suppression lived in the serialization-aware guard
``has_only_additional_properties_in_non_body_parameters``: for array/object
parameters the wire form cannot be re-validated, so the guard falls back to
mutation metadata and, for these two "nothing of the parameter was sent"
facets, fell through to "only additional properties" and skipped the check.

This module drives the **real registered check**
(``schemathesis.specs.openapi.checks.negative_data_rejection`` ->
``OpenApiSchema.evaluate_negative_data`` -> the full nine-guard chain) on
negative ``Case`` objects carrying the same ``CaseMetadata``/``PhaseData``
records the engine attaches to generated cases -- the established check-level
harness used throughout ``test/specs/openapi/test_checks.py``. A ``200`` core
``Response`` with the real (form-explode) query spelling stands in for the
always-accepting demo service; one additional test runs the real engine against
a real threaded Flask instance of that service and aggregates the recorder.

Three-state contract enforced here
----------------------------------
1. On the unfixed implementation the four
   ``test_required_container_parameter_absence_is_reported`` cases fail with
   ``Failed: DID NOT RAISE AcceptedNegativeData`` -- the exact container-absence
   gap (array/object x coverage/fuzzing). The engine integration test fails on
   the same gap end to end.
2. After the detection is completed (the guard lets an unambiguously absent
   *required* container parameter through), every test in this module and the
   whole ``pytest test/specs/openapi/`` suite pass.
3. The two control classes already reported on the current implementation keep
   reporting (missing required **string**; a present, visible **maxItems**
   violation), and the three wire-ambiguous but defensible shapes stay
   unreported in both states: an array value of ``[]`` (sends nothing), an
   array mutated to scalar text (indistinguishable from a one-element array on
   the wire), and an object mutated to a string (read as ``key=value`` text).

No report/no-report assertions are made for scenarios outside that list.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlencode

import pytest

import schemathesis
from schemathesis.core.failures import AcceptedNegativeData
from schemathesis.core.mutations import Mutation, MutationChannel, OperatorKind
from schemathesis.core.parameters import ParameterLocation
from schemathesis.engine.events import ScenarioFinished
from schemathesis.generation import GenerationMode
from schemathesis.generation.meta import (
    CaseMetadata,
    ComponentInfo,
    CoveragePhaseData,
    CoverageScenario,
    FuzzingPhaseData,
    GenerationInfo,
    PhaseInfo,
    TestPhase,
)
from schemathesis.specs.openapi.checks import negative_data_rejection
from test.utils import check_context

# Single-parameter GET operations, one per facet named in the task. Every
# operation declares exactly one query parameter so the adjacent multi-
# parameter serialization guards cannot enter the picture.
SCHEMA: dict = {
    "openapi": "3.0.2",
    "info": {"title": "t148-container-absence-regression", "version": "1.0.0"},
    "paths": {
        "/string-required": {
            "get": {
                "parameters": [
                    {
                        "in": "query",
                        "name": "key",
                        "required": True,
                        "schema": {"type": "string", "minLength": 5},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/container-array": {
            "get": {
                "parameters": [
                    {
                        "in": "query",
                        "name": "tags",
                        "required": True,
                        "schema": {"type": "array", "items": {"type": "string"}, "minItems": 2},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/container-object": {
            "get": {
                "parameters": [
                    {
                        "in": "query",
                        "name": "filter",
                        "required": True,
                        "schema": {"type": "object"},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/array-max-items": {
            "get": {
                "parameters": [
                    {
                        "in": "query",
                        "name": "tags",
                        "required": True,
                        "schema": {"type": "array", "items": {"type": "string"}, "maxItems": 1},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
}


@pytest.fixture(scope="module")
def schema():
    return schemathesis.openapi.from_dict(SCHEMA)


def _mutation(operator: OperatorKind, keywords: tuple[str, ...], parameter: str) -> Mutation:
    # Same record shape the fuzzing phase attaches (see test_checks._mutation).
    return Mutation(
        path=(parameter,),
        parameter_location=ParameterLocation.QUERY,
        schema_pointer=f"/properties/{parameter}",
        channel=MutationChannel.SCHEMA if operator is OperatorKind.NEGATE_CONSTRAINTS else MutationChannel.VALUE,
        operator=operator,
        keywords=keywords,
        parameter=parameter,
        original_value=None,
        new_value=None,
    )


def _coverage_metadata(scenario: CoverageScenario, description: str, parameter: str) -> CaseMetadata:
    return CaseMetadata(
        generation=GenerationInfo(time=0.1, mode=GenerationMode.NEGATIVE),
        components={ParameterLocation.QUERY: ComponentInfo(mode=GenerationMode.NEGATIVE)},
        phase=PhaseInfo(
            name=TestPhase.COVERAGE,
            data=CoveragePhaseData(
                scenario=scenario,
                description=description,
                location=ParameterLocation.QUERY.value,
                parameter=parameter,
                parameter_location=ParameterLocation.QUERY,
            ),
        ),
    )


def _fuzzing_metadata(mutations: tuple[Mutation, ...], parameter: str) -> CaseMetadata:
    # The engine derives the description from the mutation set; the guard only
    # reads the operator/keywords/parameter records, but keep the text realistic
    # so failure messages read like the ones in real runs.
    if any("required" in mutation.keywords for mutation in mutations):
        description = f"Missing `{parameter}` at query"
    else:
        description = "Negated constraint"
    return CaseMetadata(
        generation=GenerationInfo(time=0.1, mode=GenerationMode.NEGATIVE),
        components={ParameterLocation.QUERY: ComponentInfo(mode=GenerationMode.NEGATIVE)},
        phase=PhaseInfo(
            name=TestPhase.FUZZING,
            data=FuzzingPhaseData(
                description=description,
                parameter=parameter,
                parameter_location=ParameterLocation.QUERY,
                location=None,
                mutations=mutations,
            ),
        ),
    )


def _broken_service_response(response_factory, path: str, query: Mapping[str, object]):
    """A ``200`` response from the demo service that accepts everything.

    The request URL carries the same form-explode spelling the serializer would
    send (empty lists encode to no query pair, repeated array values repeat the
    key), so the check's wire-parsing guards see what the server actually got.
    """
    query_string = urlencode(dict(query), doseq=True)
    url = f"http://gateway-demo.example{path}" + (f"?{query_string}" if query_string else "")
    return response_factory.core(status_code=200, method="GET", url=url)


def _evaluate_check(schema, response_factory, path: str, query: Mapping[str, object], metadata: CaseMetadata):
    operation = schema[path]["GET"]
    case = operation.Case(query=dict(query), _meta=metadata)
    response = _broken_service_response(response_factory, path, query)
    return negative_data_rejection(check_context(), response, case)


def _assert_reported(schema, response_factory, path, query, metadata, parameter: str) -> None:
    with pytest.raises(AcceptedNegativeData) as exc_info:
        _evaluate_check(schema, response_factory, path, query, metadata)
    message = str(exc_info.value)
    assert "Invalid data should have been rejected" in message
    # The report must name the very parameter whose absence was the negation.
    assert parameter in message


# ---------------------------------------------------------------------------
# Gap assertions: container required parameter entirely absent.
# These four are the regression itself: on the current (unfixed) implementation
# the check is suppressed and the `pytest.raises` block fails with DID NOT RAISE.
# ---------------------------------------------------------------------------

_CONTAINER_ABSENCE_FACETS = [
    pytest.param(
        "/container-array",
        "tags",
        "coverage",
        id="array-coverage-missing-parameter",
    ),
    pytest.param(
        "/container-array",
        "tags",
        "fuzzing-required-removal",
        id="array-fuzzing-negate-required",
    ),
    pytest.param(
        "/container-object",
        "filter",
        "coverage",
        id="object-coverage-missing-parameter",
    ),
    pytest.param(
        "/container-object",
        "filter",
        "fuzzing-required-removal",
        id="object-fuzzing-negate-required",
    ),
]


@pytest.mark.parametrize(("path", "parameter", "form"), _CONTAINER_ABSENCE_FACETS)
def test_required_container_parameter_absence_is_reported(
    schema, response_factory, path: str, parameter: str, form: str
):
    if form == "coverage":
        metadata = _coverage_metadata(
            CoverageScenario.MISSING_PARAMETER,
            f"Missing `{parameter}` at query",
            parameter,
        )
    else:
        metadata = _fuzzing_metadata(
            (
                _mutation(
                    OperatorKind.NEGATE_CONSTRAINTS,
                    ("required",),
                    parameter,
                ),
            ),
            parameter,
        )
    # query={} is the whole point: the parameter is not in the request at all.
    _assert_reported(schema, response_factory, path, {}, metadata, parameter)


# ---------------------------------------------------------------------------
# Controls: report on the current implementation and must keep reporting after
# the detection fix (guards against the fix trading the known-good paths).
# ---------------------------------------------------------------------------


def test_scalar_required_parameter_absence_is_reported(schema, response_factory):
    # The task's scalar control: a required string query parameter missing via
    # the coverage MISSING_PARAMETER scenario is already reported on baseline.
    metadata = _coverage_metadata(
        CoverageScenario.MISSING_PARAMETER,
        "Missing `key` at query",
        "key",
    )
    _assert_reported(schema, response_factory, "/string-required", {}, metadata, "key")


def test_visible_array_maxitems_violation_is_reported(schema, response_factory):
    # Present, wire-visible constraint violation (two items against maxItems: 1)
    # keeps reporting -- leniency is not blanket by parameter type. This mirrors
    # the official test_negative_data_rejection_reports_negated_array_query_parameter.
    metadata = _fuzzing_metadata(
        (_mutation(OperatorKind.NEGATE_CONSTRAINTS, ("maxItems",), "tags"),),
        "tags",
    )
    _assert_reported(
        schema,
        response_factory,
        "/array-max-items",
        {"tags": ["", ""]},
        metadata,
        "tags",
    )


# ---------------------------------------------------------------------------
# Lenient pins: wire-ambiguous container shapes that the check deliberately
# suppresses today and must still suppress after the absence detection is fixed.
# These assert "no report" in both states.
# ---------------------------------------------------------------------------

_LENIENT_PIN_IDS = ["array-empty-list-vanishes", "array-mutated-to-scalar-text", "object-mutated-to-string"]


@pytest.mark.parametrize("pin", _LENIENT_PIN_IDS)
def test_wire_ambiguous_container_shapes_remain_unreported(schema, response_factory, pin: str):
    if pin == "array-empty-list-vanishes":
        # A required array generated as [] sends no `tags` pair on the wire;
        # the fuzzing required-negation record stays paired with a present value.
        path, query, metadata = (
            "/container-array",
            {"tags": []},
            _fuzzing_metadata(
                (_mutation(OperatorKind.NEGATE_CONSTRAINTS, ("required",), "tags"),),
                "tags",
            ),
        )
    elif pin == "array-mutated-to-scalar-text":
        # Coverage INCORRECT_TYPE replaces the array with scalar text;
        # `?tags=AAA` is wire-indistinguishable from a one-element string array.
        path, query, metadata = (
            "/container-array",
            {"tags": "AAA"},
            _coverage_metadata(CoverageScenario.INCORRECT_TYPE, "Incorrect type", "tags"),
        )
    else:
        # A fuzzing CHANGE_TYPE turns the object parameter into a string, which
        # frameworks read as key=value text rather than an absent object.
        path, query, metadata = (
            "/container-object",
            {"filter": "abc"},
            _fuzzing_metadata(
                (_mutation(OperatorKind.CHANGE_TYPE, ("type",), "filter"),),
                "filter",
            ),
        )

    assert _evaluate_check(schema, response_factory, path, query, metadata) is None


# ---------------------------------------------------------------------------
# End-to-end anchor: the real engine generates coverage negative cases and sends
# them to a real Flask service that returns 200 for everything; the recorder
# must hold a failed negative_data_rejection node for the container missing
# scenarios. The check-level matrix above covers the fuzzing-required form with
# exact engine-shaped records; this test anchors the generated HTTP path.
# ---------------------------------------------------------------------------


def _make_broken_gateway_app(schema: dict):
    from flask import Flask, jsonify

    app = Flask("t148-broken-gateway")

    @app.route("/openapi.json")
    def openapi_document():
        return jsonify(schema)

    @app.route("/string-required")
    def string_required():
        return jsonify({"accepted": True})

    @app.route("/container-array")
    def container_array():
        return jsonify({"accepted": True})

    @app.route("/container-object")
    def container_object():
        return jsonify({"accepted": True})

    @app.route("/array-max-items")
    def array_max_items():
        return jsonify({"accepted": True})

    return app


def _collect_failed_ndr_signatures(events) -> list[dict]:
    signatures: list[dict] = []
    for event in events:
        if not isinstance(event, ScenarioFinished):
            continue
        label = getattr(event, "label", None) or "?"
        recorder = event.recorder
        failed_case_ids = {
            case_id
            for case_id, nodes in recorder.checks.items()
            for node in nodes
            if node.name == "negative_data_rejection"
            and getattr(node.status, "value", node.status) == "failure"
        }
        for case_id in failed_case_ids:
            case_node = recorder.cases.get(case_id)
            if case_node is None:
                continue
            case = case_node.value
            meta = getattr(case, "_meta", None)
            if meta is None:
                continue
            data = meta.phase.data
            scenario = getattr(data.scenario, "value", data.scenario) if getattr(data, "scenario", None) else None
            phase_name = meta.phase.name
            signatures.append(
                {
                    "label": label,
                    "phase": phase_name.value if hasattr(phase_name, "value") else str(phase_name),
                    "scenario": scenario,
                    "parameter": getattr(data, "parameter", None),
                }
            )
    return signatures


def test_engine_reports_missing_container_parameters_against_always_200_service(app_runner):
    app = _make_broken_gateway_app(SCHEMA)
    # `openapi_url` already points at the app's `/openapi.json` route.
    schema_url = app_runner.openapi_url(app)

    engine_schema = schemathesis.openapi.from_url(schema_url)
    # Deterministic, negative-only bounded run; the coverage phase enumerates
    # MISSING_PARAMETER for every required parameter, containers included.
    engine_schema.config.seed = 42
    engine_schema.config.generation.update(modes=[GenerationMode.NEGATIVE])
    engine_schema.config.phases.examples.enabled = False
    engine_schema.config.phases.stateful.enabled = False
    engine_schema.config.phases.fuzzing.generation.update(max_examples=80)

    events = list(schemathesis.engine.from_schema(engine_schema).execute())
    reported = _collect_failed_ndr_signatures(events)

    def is_reported(path_suffix: str, scenario: CoverageScenario, parameter: str) -> bool:
        scenario_value = scenario.value
        return any(
            signature["label"].endswith(path_suffix)
            and signature["phase"] == TestPhase.COVERAGE.value
            and signature["scenario"] == scenario_value
            and signature["parameter"] == parameter
            for signature in reported
        )

    missing = []
    if not is_reported("/container-array", CoverageScenario.MISSING_PARAMETER, "tags"):
        missing.append("coverage MISSING_PARAMETER for required array `tags` on GET /container-array")
    if not is_reported("/container-object", CoverageScenario.MISSING_PARAMETER, "filter"):
        missing.append("coverage MISSING_PARAMETER for required object `filter` on GET /container-object")
    # Scalar control through the same real pipeline.
    if not is_reported("/string-required", CoverageScenario.MISSING_PARAMETER, "key"):
        missing.append("coverage MISSING_PARAMETER for required string `key` on GET /string-required")

    assert not missing, (
        "negative_data_rejection did not report the following missing-required facets "
        f"against the always-200 service:\n- "
        + "\n- ".join(missing)
        + f"\nObserved failed ndr signatures: {reported!r}"
    )
