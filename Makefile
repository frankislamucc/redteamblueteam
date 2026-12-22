# Hardware-security project: AES-128 fault injection (Red/Blue team)
# Run from the project root, e.g.  make baseline

PY      := .venv/bin/python
IVERILOG:= iverilog -g2012 -Wall
VVP     := vvp

CLEAN_SRC := clean/aes_sbox.v clean/aes_core.v

.PHONY: all baseline attack defence reattack compare vectors venv tidy

all: baseline

venv: .venv/bin/python
.venv/bin/python: requirements.txt
	uv venv --python 3.13 .venv
	uv pip install --python .venv/bin/python -r requirements.txt
	touch $@

clean/aes_sbox.v: clean/gen_sbox.py
	python3 clean/gen_sbox.py

testbench_or_experiments/vectors.hex: testbench_or_experiments/gen_vectors.py | venv
	$(PY) testbench_or_experiments/gen_vectors.py

vectors: testbench_or_experiments/vectors.hex

# ---- Stage 1: clean baseline ---------------------------------------------
build/tb_clean.vvp: $(CLEAN_SRC) clean/tb_clean.v
	@mkdir -p build results
	$(IVERILOG) -o $@ $(CLEAN_SRC) clean/tb_clean.v

baseline: build/tb_clean.vvp testbench_or_experiments/vectors.hex
	@mkdir -p results
	$(VVP) build/tb_clean.vvp | tee results/clean_log.txt

# ---- Stage 2: fault-injection attack (Red Team) --------------------------
build/tb_fault.vvp: $(CLEAN_SRC) attack/tb_fault.v
	@mkdir -p build results
	$(IVERILOG) -o $@ $(CLEAN_SRC) attack/tb_fault.v

attack: build/tb_fault.vvp | venv
	@mkdir -p results
	$(VVP) build/tb_fault.vvp | tee results/attack_log.txt
	$(PY) attack/dfa_attack.py

# ---- Stage 3: defence (Blue Team) ----------------------------------------
build/tb_defended.vvp: clean/aes_sbox.v defence/aes_core_parity.v defence/tb_defended.v
	@mkdir -p build results
	$(IVERILOG) -o $@ clean/aes_sbox.v defence/aes_core_parity.v defence/tb_defended.v

defence: build/tb_defended.vvp testbench_or_experiments/vectors.hex | venv
	@mkdir -p results
	$(VVP) build/tb_defended.vvp | tee results/defence_log.txt
	$(PY) defence/analyze_defence.py

# ---- Stage 4: re-attack the defended core (bonus) ------------------------
build/tb_reattack.vvp: clean/aes_sbox.v defence/aes_core_parity.v testbench_or_experiments/tb_reattack.v
	@mkdir -p build results
	$(IVERILOG) -o $@ clean/aes_sbox.v defence/aes_core_parity.v testbench_or_experiments/tb_reattack.v

reattack: build/tb_reattack.vvp | venv
	@mkdir -p results
	$(VVP) build/tb_reattack.vvp | tee results/reattack_log.txt
	$(PY) attack/dfa_attack.py testbench_or_experiments/reattack_faults.txt reattack

compare: | venv
	$(PY) testbench_or_experiments/compare.py

# Run the whole pipeline end to end
pipeline: baseline attack defence reattack compare

tidy:
	rm -rf build
