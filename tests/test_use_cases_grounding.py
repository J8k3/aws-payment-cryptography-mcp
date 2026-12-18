"""
Grounding tests: the use-cases catalog vs the installed botocore service model.

The catalog (aws-payment-cryptography-data-plane-use-cases.json) makes
machine-checkable claims — which operations exist, their endpoints, and which
request fields are required. The botocore service model for
payment-cryptography-data is generated from the same source AWS generates the
service from, so any disagreement is either a transcription error in the
catalog or the service moving (an operation added/changed in a newer SDK).
Either way it must surface as a named failure, not wait to be noticed.

This is the mechanism that would have caught the issue #15 field-list error
(PrimaryAccountNumber/PanSequenceNumber listed as top-level required fields
when they are members inside the SessionKeyDerivationAttributes union).

No AWS credentials required — the service model ships inside botocore.
"""

import json
from pathlib import Path

import botocore.session
import pytest

_CATALOG_PATH = Path(__file__).parent.parent / "aws-payment-cryptography-data-plane-use-cases.json"


@pytest.fixture(scope="module")
def catalog():
    return json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def service_model():
    return botocore.session.get_session().get_service_model("payment-cryptography-data")


@pytest.fixture(scope="module")
def catalog_ops(catalog):
    return {op["name"]: op for op in catalog["operations"]}


class TestCatalogMatchesSdkModel:
    def test_every_catalog_operation_exists_in_sdk_model(self, catalog_ops, service_model):
        phantom = sorted(set(catalog_ops) - set(service_model.operation_names))
        assert not phantom, (
            f"Catalog claims operations the SDK model does not define: {phantom}. "
            "Either the catalog invented them or the installed botocore is too old "
            "to know them — pin the intended minimum botocore version if the latter."
        )

    def test_catalog_is_complete_vs_sdk_model(self, catalog_ops, service_model):
        missing = sorted(set(service_model.operation_names) - set(catalog_ops))
        assert not missing, (
            f"The SDK model defines data-plane operations the catalog does not "
            f"cover: {missing}. The catalog claims to enumerate all documented "
            "operations — add entries for these (this is how "
            "GenerateAuthRequestCryptogram went unnoticed until issue #15)."
        )

    def test_required_fields_match_sdk_model(self, catalog_ops, service_model):
        mismatches = {}
        for name, op in catalog_ops.items():
            if name not in service_model.operation_names:
                continue  # reported by the existence test
            model_required = set(
                service_model.operation_model(name).input_shape.required_members
            )
            catalog_required = set(op.get("required_fields", []))
            if model_required != catalog_required:
                mismatches[name] = {
                    "catalog_only": sorted(catalog_required - model_required),
                    "model_only": sorted(model_required - catalog_required),
                }
        assert not mismatches, (
            f"required_fields disagree with the SDK model: {mismatches}. "
            "catalog_only fields are usually transcription errors (e.g. union "
            "members promoted to top level); model_only fields mean the request "
            "shape gained a required member."
        )

    def test_optional_fields_match_sdk_model(self, catalog_ops, service_model):
        # Optional members drift silently: AWS added IncomingZkaAttributes and
        # OutgoingZkaAttributes to TranslatePinData and nothing here noticed.
        mismatches = {}
        for name, op in catalog_ops.items():
            if name not in service_model.operation_names:
                continue  # reported by the existence test
            shape = service_model.operation_model(name).input_shape
            model_optional = set(shape.members) - set(shape.required_members)
            catalog_optional = set(op.get("optional_fields", []))
            if model_optional != catalog_optional:
                mismatches[name] = {
                    "catalog_only": sorted(catalog_optional - model_optional),
                    "model_only": sorted(model_optional - catalog_optional),
                }
        assert not mismatches, (
            f"optional_fields disagree with the SDK model: {mismatches}. "
            "model_only fields mean the service gained a request member: add it "
            "to the catalog (and check the MCP tool exposes it)."
        )

    def test_endpoints_match_sdk_model(self, catalog_ops, service_model):
        mismatches = {}
        for name, op in catalog_ops.items():
            if name not in service_model.operation_names or "endpoint" not in op:
                continue
            http = service_model.operation_model(name).http
            model_endpoint = f"{http['method']} {http['requestUri']}"
            if op["endpoint"] != model_endpoint:
                mismatches[name] = {"catalog": op["endpoint"], "model": model_endpoint}
        assert not mismatches, f"endpoint strings disagree with the SDK model: {mismatches}"


# Union branches the SDK model has but the catalog does not cover yet. Each
# needs its own reading of the API reference before it is catalogued. Remove an
# entry when its branch is added; test_known_branch_gaps_are_still_gaps fails if
# an entry outlives its gap.
KNOWN_BRANCH_GAPS = {
    ("GenerateAuthRequestCryptogram", "SessionKeyDerivationAttributes"): {"UnionPay"},
    ("VerifyAuthRequestCryptogram", "SessionKeyDerivationAttributes"): {"UnionPay"},
    ("ReEncryptData", "IncomingEncryptionAttributes"): {"Asymmetric"},
    ("ReEncryptData", "OutgoingEncryptionAttributes"): {"Asymmetric"},
    ("VerifyPinData", "VerificationAttributes"): {"StoredPinBlock"},
}


def _union_coverage(catalog_ops, service_model):
    """Yield (op, field, model_branches, covered_branches) for every union input."""
    for name, op in catalog_ops.items():
        if name not in service_model.operation_names:
            continue
        not_documented = op.get("union_branches_not_documented_for_operation", {})
        for field, shape in service_model.operation_model(name).input_shape.members.items():
            if not shape.metadata.get("union"):
                continue
            covered = set(not_documented.get(field, {}))
            for use_case in op.get("use_cases", []):
                branch = use_case.get("variant_path", {}).get(field)
                if branch:
                    covered.add(branch)
                listed = use_case.get("behavioral_dimensions", {}).get(field)
                if isinstance(listed, list):
                    covered.update(listed)
            yield name, field, set(shape.members), covered


class TestUnionBranchCoverage:
    def test_every_union_branch_is_covered(self, catalog_ops, service_model):
        # Union branches drift silently too: AWS added ZkaEncrypt/ZkaDecrypt and
        # ZkaGenerate/ZkaVerify to EncryptData, DecryptData, GenerateMac and
        # VerifyMac, and neither field-list test could see it.
        missing = {}
        for name, field, model, covered in _union_coverage(catalog_ops, service_model):
            gap = model - covered - KNOWN_BRANCH_GAPS.get((name, field), set())
            if gap:
                missing[f"{name}.{field}"] = sorted(gap)
        assert not missing, (
            f"Union branches in the SDK model with no catalog use case: {missing}. "
            "Add a use case for each branch, or list it under "
            "union_branches_not_documented_for_operation with the reason."
        )

    def test_catalog_branches_exist_in_sdk_model(self, catalog_ops, service_model):
        phantom = {}
        for name, field, model, covered in _union_coverage(catalog_ops, service_model):
            extra = covered - model
            if extra:
                phantom[f"{name}.{field}"] = sorted(extra)
        assert not phantom, f"Catalog names union branches the SDK model lacks: {phantom}"

    def test_known_branch_gaps_are_still_gaps(self, catalog_ops, service_model):
        stale = {}
        coverage = {(n, f): (m, c) for n, f, m, c in _union_coverage(catalog_ops, service_model)}
        for key, branches in KNOWN_BRANCH_GAPS.items():
            model, covered = coverage.get(key, (set(), set()))
            closed = {b for b in branches if b in covered or b not in model}
            if closed:
                stale[f"{key[0]}.{key[1]}"] = sorted(closed)
        assert not stale, f"Remove these from KNOWN_BRANCH_GAPS, they are covered now: {stale}"
