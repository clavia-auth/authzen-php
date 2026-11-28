# Recorded AuthZEN interoperability scenario

`todo-decisions-authorization-api-1_0-02.json` is the decision file of the AuthZEN working group's
**Todo** interoperability scenario, unchanged, from
[`openid/authzen`](https://github.com/openid/authzen) at commit
`c10cac78cdcdcd12ea99c56ac071567826650441`:
`interop/authzen-todo-backend/test/decisions-authorization-api-1_0-02.json`
(SHA-256 `26a066ebece7d6b48b56ae9dc53c14b628120d259b7247b5c94d9c547411aab7`).

It records, for the scenario's users (Rick, Morty, Summer, Beth, Jerry) and the Todo application's
five actions (`can_read_user`, `can_read_todos`, `can_create_todo`, `can_update_todo`,
`can_delete_todo`), 40 access evaluation requests and 3 access evaluations requests with the decision
every conforming decision point gives. The scenario is described at
<https://authzen-interop.net/docs/scenarios/todo-1.1/>.

`test/Interop/TodoScenarioTest.php` plays it against a decision point answering from the recording:
the client must send each request exactly as recorded and read each answer as recorded, and the
middleware must let through exactly the permitted ones. `test/Integration/InteropDecisionPointTest.php`
plays the same file against a live decision point when `AUTHZEN_INTEROP_PDP` names one.

To update it, fetch the file again at a newer commit and change the commit and digest above.
