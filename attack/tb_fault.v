`timescale 1ns/1ps
module tb_fault;

    reg          clk = 1'b0;
    reg          rst_n = 1'b0;
    reg          start = 1'b0;
    reg  [127:0] key, plaintext;
    wire [127:0] ciphertext;
    wire         done, busy;
    wire [3:0]   round_o;
    wire [127:0] state_o;

    always #5 clk = ~clk;

    aes_core dut (
        .clk(clk), .rst_n(rst_n), .start(start),
        .key(key), .plaintext(plaintext),
        .ciphertext(ciphertext), .done(done), .busy(busy),
        .round_o(round_o), .state_o(state_o)
    );

    integer fd, pos, trial, i;
    reg [127:0] correct_ct, ct;
    reg [7:0]   fmask;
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
            ct = ciphertext;
            @(posedge clk);
        end
    endtask

    initial begin
        $dumpfile("results/attack.vcd");
        $dumpvars(0, tb_fault);

        masks[0] = 8'h1b; masks[1] = 8'h2d; masks[2] = 8'h7a;
        key       = 128'h000102030405060708090a0b0c0d0e0f;
        plaintext = 128'h00112233445566778899aabbccddeeff;

        fd = $fopen("attack/faults.txt", "w");

        repeat (2) @(posedge clk);
        rst_n = 1'b1;
        @(posedge clk);

        run_enc(1'b0, 4'd0, 8'h00);
        correct_ct = ct;
        $fdisplay(fd, "KEY %h", key);
        $fdisplay(fd, "PT %h", plaintext);
        $fdisplay(fd, "CORRECT %h", correct_ct);
        $display("correct ciphertext = %h", correct_ct);

        for (pos = 0; pos < 4; pos = pos + 1) begin
            for (trial = 0; trial < 3; trial = trial + 1) begin
                fmask = masks[trial];
                run_enc(1'b1, pos[3:0], fmask);
                $fdisplay(fd, "FAULT %0d %02h %h", pos, fmask, ct);
                i = 0;
                begin : countdiff
                    integer b;
                    for (b = 0; b < 16; b = b + 1)
                        if (ct[127 - 8*b -: 8] !== correct_ct[127 - 8*b -: 8])
                            i = i + 1;
                end
                $display("fault @state byte %0d mask %02h -> ct=%h  (%0d bytes differ)",
                         pos, fmask, ct, i);
            end
        end

        $fclose(fd);
        $display("--------------------------------------------------------");
        $display("RED TEAM: wrote correct + 12 faulty ciphertexts to attack/faults.txt");
        $display("--------------------------------------------------------");
        $finish;
    end

    initial begin
        #10_000_000;
        $display("ERROR: simulation timeout");
        $finish;
    end

endmodule
