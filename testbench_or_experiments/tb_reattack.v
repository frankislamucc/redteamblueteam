`timescale 1ns/1ps
// Re-attack: replay the EXACT SAME attack (masks 1b, 2d, 7a on bytes 0-3) against
// the DEFENDED core. Fair before/after test -- only the core changes, not the
// attack. The parity check catches the odd-weight fault per column (7a) and
// blanks its output, but the even-weight faults (1b, 2d) slip through, so the DFA
// still has enough faulty ciphertexts to recover the key.
module tb_reattack;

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

    integer fd, csv, pos, trial;
    integer caught, survived;
    reg [127:0] ct_out;
    reg         err_out;
    reg [127:0] fault_vec;

    reg [7:0] masks [0:2];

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

    initial begin
        $dumpfile("results/reattack.vcd");
        $dumpvars(0, tb_reattack);

        // same masks as the original attack
        masks[0] = 8'h1b; masks[1] = 8'h2d; masks[2] = 8'h7a;

        key       = 128'h000102030405060708090a0b0c0d0e0f;
        plaintext = 128'h00112233445566778899aabbccddeeff;

        fd  = $fopen("testbench_or_experiments/reattack_faults.txt", "w");
        csv = $fopen("results/reattack_results.csv", "w");
        $fdisplay(csv, "byte,mask,error,suppressed");

        repeat (2) @(posedge clk);
        rst_n = 1'b1;
        @(posedge clk);

        run_enc(1'b0, 4'd0, 8'h00);
        $fdisplay(fd, "KEY %h", key);
        $fdisplay(fd, "PT %h", plaintext);
        $fdisplay(fd, "CORRECT %h", ct_out);
        $display("defended correct ciphertext = %h  (error=%0d)", ct_out, err_out);

        caught = 0; survived = 0;
        $display("RE-ATTACK: same attack (1b, 2d, 7a) replayed on the defended core");
        for (pos = 0; pos < 4; pos = pos + 1)
            for (trial = 0; trial < 3; trial = trial + 1) begin
                run_enc(1'b1, pos[3:0], masks[trial]);
                // suppressed output (error -> ct=0) is discarded by the DFA
                if (err_out) caught = caught + 1; else survived = survived + 1;
                $fdisplay(fd, "FAULT %0d %02h %h", pos, masks[trial], ct_out);
                $fdisplay(csv, "byte%0d,%02h,%0d,%0d",
                          pos, masks[trial], err_out, (ct_out == 128'h0));
                $display("  byte %0d mask %02h: error=%0d  %s", pos, masks[trial],
                         err_out, (ct_out == 128'h0) ? "SUPPRESSED" : "released");
            end

        $fclose(fd);
        $fclose(csv);
        $display("--------------------------------------------------------");
        $display("RE-ATTACK: same attack vs the defence -> %0d/12 caught, %0d/12 survive",
                 caught, survived);
        $display("--------------------------------------------------------");
        $finish;
    end

    initial begin
        #20_000_000;
        $display("ERROR: simulation timeout");
        $finish;
    end

endmodule
