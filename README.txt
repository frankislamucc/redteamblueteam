AES-128 Fault Injection - How to run
====================================

PREREQUISITES
-------------
Run everything through the CLI.

    brew install icarus-verilog     # Verilog simulator (iverilog + vvp)

uv is used to create the Python virtual environment; make does this
automatically on the first run that needs Python.

(Optional, to view waveforms: the VaporView VS Code extension opens the
.vcd files in an editor tab.)

RUN THE WHOLE PIPELINE
----------------------
    make pipeline      # clean -> attack -> defence -> reattack -> compare

RUN A SINGLE STAGE
------------------
    make baseline      # clean AES-128 core, verified against test vectors
    make attack        # inject faults + Piret-Quisquater DFA (key recovery)
    make defence       # parity-CED core + detection sweep
    make reattack      # replay the same attack against the defended core
    make compare       # print the comparison table

CLEAN UP
--------
    make tidy          # remove build/, results/ and generated files

Each stage prints its summary to the terminal; data files, plots and
waveforms are written to results/.
