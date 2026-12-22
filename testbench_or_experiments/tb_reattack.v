// ============================================================================
// tb_reattack.v -- RE-ATTACK (bonus): defeat the parity defence
// ----------------------------------------------------------------------------
// The parity-CED core (defence/aes_core_parity.v) detects a fault only when an
// ODD number of bits in a byte flip. This re-attack injects single-byte faults
// of EVEN Hamming weight at the input of round 9: the byte's parity is
// unchanged, so the checker stays silent (error = 0), the ciphertext is NOT
// suppressed, and the Piret-Quisquater DFA works exactly as on the clean core.
//
// Target: the DEFENDED core (same one the Blue Team built).
// Output: testbench_or_experiments/reattack_faults.txt  (fed to dfa_attack.py)
//
// For contrast it also injects one ODD-weight fault per position to confirm
// those are still detected and suppressed.
// ============================================================================
`timescale 1ns/1ps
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
    integer evaded, det;
    reg [127:0] ct_out;
    reg         err_out;
    reg [127:0] fault_vec;

    // EVEN-weight masks (2 bits each) -> evade single-bit parity
    reg [7:0] even_mask [0:2];
    // ODD-weight mask (contrast) -> detected
    reg [7:0] odd_mask;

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

        even_mask[0] = 8'h03; even_mask[1] = 8'h05; even_mask[2] = 8'h06;
        odd_mask = 8'h01;

        key       = 128'h000102030405060708090a0b0c0d0e0f;
        plaintext = 128'h00112233445566778899aabbccddeeff;

        fd  = $fopen("testbench_or_experiments/reattack_faults.txt", "w");
        csv = $fopen("results/reattack_results.csv", "w");
        $fdisplay(csv, "fault_type,byte,mask,error,suppressed");

        repeat (2) @(posedge clk);
        rst_n = 1'b1;
        @(posedge clk);

        // correct ciphertext from the defended core
        run_enc(1'b0, 4'd0, 8'h00);
        $fdisplay(fd, "KEY %h", key);
        $fdisplay(fd, "PT %h", plaintext);
        $fdisplay(fd, "CORRECT %h", ct_out);
        $display("defended correct ciphertext = %h  (error=%0d)", ct_out, err_out);

        // ---- even-weight re-attack faults: evade the defence ----
        evaded = 0;
        $display("RE-ATTACK with EVEN-weight faults (should evade parity):");
        for (pos = 0; pos < 4; pos = pos + 1)
            for (trial = 0; trial < 3; trial = trial + 1) begin
                run_enc(1'b1, pos[3:0], even_mask[trial]);
                if (!err_out && ct_out != 128'h0) evaded = evaded + 1;
                $fdisplay(fd, "FAULT %0d %02h %h", pos, even_mask[trial], ct_out);
                $fdisplay(csv, "even,byte%0d,%02h,%0d,%0d",
                          pos, even_mask[trial], err_out, (ct_out == 128'h0));
                $display("  byte %0d mask %02h: error=%0d  ct=%h", pos,
                         even_mask[trial], err_out, ct_out);
            end
        $display("  -> %0d/12 faults evaded the defence (error=0, output released)",
                 evaded);

        // ---- odd-weight contrast: still detected ----
        det = 0;
        $display("CONTRAST with ODD-weight fault (should be detected):");
        for (pos = 0; pos < 4; pos = pos + 1) begin
            run_enc(1'b1, pos[3:0], odd_mask);
            if (err_out) det = det + 1;
            $fdisplay(csv, "odd,byte%0d,%02h,%0d,%0d",
                      pos, odd_mask, err_out, (ct_out == 128'h0));
            $display("  byte %0d mask %02h: error=%0d  ct=%s", pos, odd_mask,
                     err_out, (ct_out == 128'h0) ? "SUPPRESSED" : "released");
        end
        $display("  -> %0d/4 odd-weight faults detected", det);

        $fclose(fd);
        $fclose(csv);
        $display("--------------------------------------------------------");
        $display("RE-ATTACK: %0d/12 even-weight faults bypassed the defence; wrote reattack_faults.txt", evaded);
        $display("--------------------------------------------------------");
        $finish;
    end

    initial begin
        #20_000_000;
        $display("ERROR: simulation timeout");
        $finish;
    end

endmodule
