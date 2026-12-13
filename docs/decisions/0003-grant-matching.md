# 0003: Grants match normalized references and operation class

- Status: accepted (2026-12-13)

## Context
INV-4 limits a grant to the same requester, the same items and the same operation kind. Resolving names to upstream ids needs the local key, and the key is only available after an approval. So grants cannot be matched on resolved ids before deciding whether to prompt.

## Decision
- A grant stores the normalized `pass://` references the user approved, as scopes. A reference without a field covers every field of that item; nothing else is widened.
- A grant also stores a `GrantClass`: `List`, `Read`, `Run(command)` or `Inject(output)`. A `get` grant never serves `run`, and a `run` grant never serves another command (raised by a security review).
- A request matches only if one grant covers every requested scope.

## Consequences
- Naming the same item differently (id instead of title) needs a new approval. That fails closed and is acceptable.
- A loop in one script that reads the same references gets one prompt per distinct set of references.
