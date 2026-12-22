- Go SDK tap budget: `Server.MaxTapStreams` bounds the response taps a
  conn holds (default `0` = twice `MaxStreams`); before, taps whose
  handler was slower than the responses piled up with their bodies
  without a limit. A tap holds its slot until its stream task ends, past
  the point where the engine frees it. A tap that finds no slot free is
  not inspected (no handler call; a plain `allow` stops the copy); it is
  counted in `Server.TapsSkipped()` and logged at most once a minute.
  Requests and held responses never use the budget
