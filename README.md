# AES-128 Fault Injection — How to run

## Prerequisites

Run everything through the CLI

```bash
brew install icarus-verilog     # Verilog simulator (iverilog + vvp)
```

`uv` is used to create the Python virtual environment — `make` does this
automatically on the first run that needs Python.

*(Optional, to view waveforms:* the **VaporView** VS Code extension opens the
`.vcd` files in an editor tab.)*

## Run the whole pipeline

```bash
make pipeline      # clean -> attack -> defence -> reattack -> compare
```

## Run a single stage

```bash
make baseline      # clean AES-128 core, verified against test vectors
make attack        # inject faults + Piret-Quisquater DFA (key recovery)
make defence       # parity-CED core + detection sweep
make reattack      # replay the same attack against the defended core
make compare       # print the comparison table
```

## Clean up

```bash
make tidy          # remove the build/ directory
```

Each stage prints its summary to the terminal; data files, plots and waveforms
are written to `results/`.
