- Go SDK `Verdict.BodyStream`, Rust SDK `Verdict::body_stream`: an
  allow with the flag set sent `body-stream` but never the BODY frames
  it announces, so the engine waited until `xngin_timeout` and answered
  503; with a replacement over one frame also in `ReqBody`/`req_body`
  or `ResBody`/`res_body`, the VERDICT exceeded `max-frame-size` and
  the engine closed the agent connection (`bad frame len`), failing
  every stream on it. The SDKs now send the replacement as BODY frames
  after the VERDICT, from `ReqBody`/`req_body` on a request stream and
  `ResBody`/`res_body` on an `http-response` stream, each frame within
  `max-frame-size`. With that field unset the verdict is answered deny
  500 "agent error"; on an async step, a response tap or a verdict
  other than allow the flag and that field are dropped.
