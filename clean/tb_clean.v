// ============================================================================
// tb_clean.v -- CLEAN baseline testbench
// ----------------------------------------------------------------------------
// Reads test vectors {key, plaintext, expected_ciphertext} from a hex file,
// runs each through aes_core, and checks the result. Reports pass/fail count
// and the measured latency in clock cycles. Dumps a VCD waveform.
//
// Vector file format: one line per vector, 96 hex chars = key|pt|ct.
// ============================================================================
`timescale 1ns/1ps
module tb_clean;

    parameter VEC_FILE = "testbench_or_experiments/vectors.hex";
    parameter VCD_FILE = "results/clean.vcd";
    parameter MAX_VEC  = 1024;

    reg          clk = 1'b0;
    reg          rst_n = 1'b0;
    reg          start = 1'b0;
    reg  [127:0] key, plaintext;
    wire [127:0] ciphertext;
    wire         done, busy;
    wire [3:0]   round_o;
    wire [127:0] state_o;

    always #5 clk = ~clk;   // 100 MHz

    aes_core dut (
        .clk(clk), .rst_n(rst_n), .start(start),
        .key(key), .plaintext(plaintext),
        .ciphertext(ciphertext), .done(done), .busy(busy),
        .round_o(round_o), .state_o(state_o)
    );

    reg [383:0] vectors [0:MAX_VEC-1];
    integer n_vec, i, pass, fail, cycles, out_fd;
    reg [127:0] expected;

    initial begin
        $dumpfile(VCD_FILE);
        $dumpvars(0, tb_clean);

        for (i = 0; i < MAX_VEC; i = i + 1) vectors[i] = 384'bx;
        $readmemh(VEC_FILE, vectors);
        n_vec = 0;
        while (n_vec < MAX_VEC && vectors[n_vec] !== 384'bx) n_vec = n_vec + 1;
        if (n_vec == 0) begin
            $display("ERROR: no vectors loaded from %s", VEC_FILE);
            $finish;
        end

        out_fd = $fopen("results/clean_results.csv", "w");
        $fdisplay(out_fd, "index,key,plaintext,expected,got,cycles,pass");

        pass = 0; fail = 0;
        repeat (2) @(posedge clk);
        rst_n = 1'b1;
        @(posedge clk);

        for (i = 0; i < n_vec; i = i + 1) begin
            {key, plaintext, expected} = vectors[i];
            @(negedge clk) start = 1'b1;
            @(negedge clk) start = 1'b0;
            cycles = 1;
            while (!done) begin
                @(posedge clk); #1;
                cycles = cycles + 1;
            end
            if (ciphertext === expected) pass = pass + 1;
            else begin
                fail = fail + 1;
                $display("FAIL vec %0d: got %h expected %h", i, ciphertext, expected);
            end
            $fdisplay(out_fd, "%0d,%h,%h,%h,%h,%0d,%0d",
                      i, key, plaintext, expected, ciphertext, cycles,
                      ciphertext === expected);
            if (i < 2)
                $display("vec %0d  key=%h  pt=%h\n        ct=%h  (%s, %0d cycles)",
                         i, key, plaintext, ciphertext,
                         (ciphertext === expected) ? "PASS" : "FAIL", cycles);
            @(posedge clk);
        end

        $fclose(out_fd);
        $display("--------------------------------------------------------");
        $display("CLEAN BASELINE: %0d / %0d vectors passed, %0d failed", pass, n_vec, fail);
        $display("Latency: %0d clock cycles per block (start -> done)", cycles);
        $display("--------------------------------------------------------");
        $finish;
    end

    // Safety timeout
    initial begin
        #10_000_000;
        $display("ERROR: simulation timeout");
        $finish;
    end

endmodule
