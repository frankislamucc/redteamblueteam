// ============================================================================
// tb_defended.v -- BLUE TEAM testbench for the parity-protected AES core
// ----------------------------------------------------------------------------
// Phase 1 (no false positives): run every test vector with NO fault; the
//         ciphertext must still be correct and `error` must stay 0.
// Phase 2 (detection vs fault weight): inject single-byte faults of Hamming
//         weight 1..8 at the round-9 input; record whether each is detected.
// Phase 3 (replay the Red-Team attack): inject the exact 12 faults from the
//         attack stage; record detection + output suppression, and write the
//         (suppressed) faulty ciphertexts for an optional DFA re-run.
//
// Same force/release fault model as attack/tb_fault.v. The defended core is
// not modified by the testbench.
// ============================================================================
`timescale 1ns/1ps
module tb_defended;

    reg          clk = 1'b0;
    reg          rst_n = 1'b0;
    reg          start = 1'b0;
    reg  [127:0] key, plaintext;
    wire [127:0] ciphertext;
    wire         done, busy, error;
    wire [3:0]   round_o;
    wire [127:0] state_o;

    always #5 clk = ~clk;

    aes_core_parity dut (
        .clk(clk), .rst_n(rst_n), .start(start),
        .key(key), .plaintext(plaintext),
        .ciphertext(ciphertext), .done(done), .busy(busy), .error(error),
        .round_o(round_o), .state_o(state_o)
    );

    parameter VEC_FILE = "testbench_or_experiments/vectors.hex";
    parameter MAX_VEC  = 1024;
    reg [383:0] vectors [0:MAX_VEC-1];
    integer n_vec, i, pass, false_alarm, csv, fdf;
    reg [127:0] expected, ct_out;
    reg         err_out;

    // ---- one encryption, optional fault at round-9 input ----
    reg [127:0] fault_vec;
    task run_enc;
        input        do_fault;
        input [3:0]  fbyte;
        input [7:0]  fmask_in;
        begin
            @(negedge clk) start = 1'b1;
            @(negedge clk) start = 1'b0;
            if (do_fault) begin
                wait (dut.round == 4'd9);
                @(negedge clk);
                fault_vec = {120'b0, fmask_in} << (8*(15 - fbyte));
                force dut.state = dut.state ^ fault_vec;
                @(posedge clk);
                #0 release dut.state;
            end
            wait (done == 1'b1);
            ct_out  = ciphertext;
            err_out = error;
            @(posedge clk);
        end
    endtask

    // weight-w single-byte masks (low w bits set) for the sweep
    function [7:0] wmask;
        input integer w;
        wmask = (8'hff >> (8 - w));
    endfunction

    integer w, detected_sweep;
    // attack replay data
    reg [7:0]  amask [0:2];
    integer pos, trial, detected_replay, suppressed_replay;

    initial begin
        $dumpfile("results/defence.vcd");
        $dumpvars(0, tb_defended);

        for (i = 0; i < MAX_VEC; i = i + 1) vectors[i] = 384'bx;
        $readmemh(VEC_FILE, vectors);
        n_vec = 0;
        while (n_vec < MAX_VEC && vectors[n_vec] !== 384'bx) n_vec = n_vec + 1;

        csv = $fopen("results/defence_results.csv", "w");
        $fdisplay(csv, "phase,detail,mask,hamming_weight,error,suppressed");

        repeat (2) @(posedge clk);
        rst_n = 1'b1;
        @(posedge clk);

        // ---------- Phase 1: no false positives ----------
        pass = 0; false_alarm = 0;
        for (i = 0; i < n_vec; i = i + 1) begin
            {key, plaintext, expected} = vectors[i];
            run_enc(1'b0, 4'd0, 8'h00);
            if (ct_out === expected) pass = pass + 1;
            if (err_out) false_alarm = false_alarm + 1;
        end
        $display("PHASE 1 (no fault): %0d/%0d correct, %0d false alarms",
                 pass, n_vec, false_alarm);
        $fdisplay(csv, "clean,%0d_vectors,--,--,%0d,--", n_vec, false_alarm);

        // ---------- Phase 2: detection vs Hamming weight ----------
        key       = 128'h000102030405060708090a0b0c0d0e0f;
        plaintext = 128'h00112233445566778899aabbccddeeff;
        detected_sweep = 0;
        $display("PHASE 2 (fault-weight sweep at round-9 input, state byte 0):");
        for (w = 1; w <= 8; w = w + 1) begin
            run_enc(1'b1, 4'd0, wmask(w));
            if (err_out) detected_sweep = detected_sweep + 1;
            $display("  weight %0d (mask %02h): error=%0d  ciphertext=%s",
                     w, wmask(w), err_out,
                     (ct_out == 128'h0) ? "SUPPRESSED" : "released");
            $fdisplay(csv, "weight_sweep,byte0,%02h,%0d,%0d,%0d",
                      wmask(w), w, err_out, (ct_out == 128'h0));
        end
        $display("  -> %0d/8 detected (parity catches ODD-weight faults only)",
                 detected_sweep);

        // ---------- Phase 3: replay the Red-Team attack ----------
        amask[0] = 8'h1b; amask[1] = 8'h2d; amask[2] = 8'h7a;
        detected_replay = 0; suppressed_replay = 0;
        fdf = $fopen("defence/faults_defended.txt", "w");
        $fdisplay(fdf, "KEY %h", key);
        $fdisplay(fdf, "PT %h", plaintext);
        // correct output through the defended core
        run_enc(1'b0, 4'd0, 8'h00);
        $fdisplay(fdf, "CORRECT %h", ct_out);
        $display("PHASE 3 (replay attack's 12 faults through the defence):");
        for (pos = 0; pos < 4; pos = pos + 1)
            for (trial = 0; trial < 3; trial = trial + 1) begin
                run_enc(1'b1, pos[3:0], amask[trial]);
                if (err_out)            detected_replay   = detected_replay + 1;
                if (ct_out == 128'h0)   suppressed_replay = suppressed_replay + 1;
                $fdisplay(fdf, "FAULT %0d %02h %h", pos, amask[trial], ct_out);
                $fdisplay(csv, "attack_replay,byte%0d,%02h,--,%0d,%0d",
                          pos, amask[trial], err_out, (ct_out == 128'h0));
            end
        $fclose(fdf);
        $display("  -> %0d/12 detected, %0d/12 ciphertexts suppressed",
                 detected_replay, suppressed_replay);

        $fclose(csv);
        $display("--------------------------------------------------------");
        $display("DEFENCE SUMMARY: clean=%0d/%0d ok, false_alarms=%0d, weight_sweep=%0d/8, attack_replay_detected=%0d/12",
                 pass, n_vec, false_alarm, detected_sweep, detected_replay);
        $display("--------------------------------------------------------");
        $finish;
    end

    initial begin
        #50_000_000;
        $display("ERROR: simulation timeout");
        $finish;
    end

endmodule
