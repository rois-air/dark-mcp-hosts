# archive — dashboard v1, closed 2026-08-25

`prd-2026-08-25-dashboard-v1.json` and `progress-2026-08-25-dashboard-v1.txt` are the
completed record of the first dashboard build: 204 stories, 194 passing when the loop was
stopped.

Closed by the user's decision to **discard the v1 frontend and rebuild page by page on top
of the API**, not because the work failed its own criteria. Kept because the reasoning is
still worth reading:

- **The API layer survives.** RV11-RV14 extracted the payload contract, the funnel/PaaS,
  targets and runs payloads, and a contract test asserting HTML and JSON can never disagree.
  That is the foundation v2 builds on; only the rendering is being discarded.
- **`dashboard-review.md` carries the measurements**, not this file - every UX finding, what
  was measured rather than assumed, and where a complaint turned out to be different from
  how it was reported.
- **Known-unfixed at close:** /claimable cold-renders in 26.2s (RV35, never started);
  /review 5.8s; the loading indicator (RV34) was in flight and never landed. Cold timings
  for every tab are in dashboard-review.md under "round 2 addenda".
- **Two open seams with peer sessions** are recorded in dashboard-review.md and in the
  session log: the `slot_generated_pattern` / `tenant_slot_exception_pattern` inversion with
  `running pipeline`, and the review-decision-as-spend-authorization question with the
  acquire tool.

Nothing here is a live work queue. v2 stories go in a fresh prd.json at the repo root.
