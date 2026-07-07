# Detection Development Lifecycle

How a detection goes from idea to production in this repo. This mirrors the
"detection-as-code" workflow used by mature SOC / detection-engineering teams
(Palantir, Netflix, Elastic, and the Detection Engineering community all describe
variants of this).

```
  1. Hypothesis         2. Author            3. Validate          4. Deploy           5. Tune
  ┌───────────┐         ┌──────────┐         ┌──────────┐         ┌──────────┐        ┌──────────┐
  │ "An attacker│  ──▶  │ write     │  ──▶   │ schema +  │  ──▶   │ terraform │  ──▶  │ triage    │
  │  would do X │       │ det YAML  │        │ pytest CI │        │ + deploy  │       │ FPs, note │
  │  visible as │       │ + ATT&CK  │        │ + simulate│        │ py apply  │       │ tuning in │
  │  event Y"   │       │ mapping   │        │ it fires  │        │           │       │ the YAML  │
  └───────────┘         └──────────┘         └──────────┘         └──────────┘        └──────────┘
```

### 1. Hypothesis
Start from adversary behavior, not from a log field. *"An attacker who phished an IAM user
would try to widen their access by attaching an admin policy — that surfaces as an
`iam:AttachUserPolicy` / `AttachRolePolicy` event with a permissive policy ARN."* That
becomes DET-006.

### 2. Author
Write the detection as a YAML file in [`detections/`](../detections/). Every rule declares:
- the log source and the exact event selector,
- the ATT&CK tactic/technique,
- severity + owner,
- **known false positives and tuning guidance** (this is what separates a real detection
  from a tutorial one),
- a reference to the simulation that exercises it.

### 3. Validate
- `pytest -q` checks every rule against the [JSON Schema](../detections/schema/detection.schema.json)
  and asserts the ATT&CK IDs are well-formed.
- `python tooling/simulate.py --scenario <name>` generates benign telemetry that *should*
  trip the rule, so you can confirm the alarm transitions to `ALARM` and SNS fires.
- CI runs the schema validation on every pull request.

### 4. Deploy
`python tooling/deploy_detections.py --apply` reads the YAML and creates the corresponding
CloudWatch **metric filter + alarm** (and wires it to the SNS topic Terraform created).
Infra (the pipeline) is Terraform; content (the rules) is Python-deployed so detections can
change fast without a full infra apply.

### 5. Tune
When a detection produces a false positive, the fix is a **code change** to the YAML
(add an exclusion, raise a threshold) that goes through review — never a silent console edit.
The `tuning` and `false_positives` blocks in each rule are the living record of that process.

---

## Definition of done for a detection

A detection is not "done" when it's deployed. It's done when:

- [ ] It maps to a specific ATT&CK technique.
- [ ] It has a documented severity and owner.
- [ ] It has at least one known false-positive scenario written down.
- [ ] There is a simulation that makes it fire on demand.
- [ ] The runbook / playbook an analyst should follow when it fires is linked.
- [ ] It passes schema validation in CI.
