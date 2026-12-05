# Replayable examples

One end-to-end example per technique family Lictor builds **and** delivers.
Each replays the same chain: facts in, Augure's decision, the payload
assembled from those facts, delivery over a socket to a **synthetic**
vulnerable service, the flag read back.

Every target is synthetic and in-sample: inline C compiled on the spot
(`spec/support/vuln_server.rb`) printing a `FLAG{synthetic_*}` literal
invented for this repository. These examples show that the pipeline works
for each family; they say nothing about unseen binaries. See
[docs/delivery-rate.md](../docs/delivery-rate.md) for the measured
build/delivery rates and the families that are not built.

Requirements: `gcc` and `nm` (the services are compiled when you run an
example). From the repository root:

```sh
bundle exec ruby examples/ret2win.rb
```

| Example | Family | What it shows |
| --- | --- | --- |
| [ret2win.rb](ret2win.rb) | `ret2func` | non-PIE overflow, return into the win symbol named by a fact |
| [pie_leak.rb](pie_leak.rb) | `pie_strike` | PIE service volunteers a pointer; base derived, win computed base+offset on one connection |
| [callme.rb](callme.rb) | `callme` | three ordered calls, arguments through pop gadgets read from facts |
| [ret2csu.rb](ret2csu.rb) | `ret2csu` | the universal gadget pair drives rdx/rsi/edi through a function-pointer cell |
| [srop.rb](srop.rb) | `srop` | a forged sigreturn frame, every register from facts |
| [srop_pie_leak.rb](srop_pie_leak.rb) | `srop` | the same frame under PIE, each address computed from a leak |

Lictor never selects a technique. Each example prints Augure's decision for
its facts next to the technique it delivers; where they differ the example
says so rather than hiding it. The layouts are data (the shape of a pack's
`build:` section), and every address is a fact or base-plus-offset over a
leak.

`replay_support.rb` is the shared driver. The examples are exercised by
`spec/examples_spec.rb`, so they cannot rot.
