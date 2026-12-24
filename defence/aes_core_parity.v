// AES-128 core with a parity check on each state byte.
// Based on Bertoni et al. (IEEE TC 2003): we keep one predicted parity bit
// per byte and compare it against the real parity every cycle. If a glitch
// flips an odd number of bits in a byte, the two disagree and we flag it and
// blank the output. With no fault it behaves exactly like the clean core.
`timescale 1ns/1ps
module aes_core_parity (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    output reg  [127:0] ciphertext,
    output reg          done,
    output wire         busy,
    output reg          error,      // high if a fault was caught this run
    output wire [3:0]   round_o,
    output wire [127:0] state_o
);

    reg [127:0] state;
    reg [127:0] rkey;
    reg [7:0]   rcon;
    reg [3:0]   round;
    reg [15:0]  pstate;             // predicted parity, bit i = parity of byte i
    reg         err_sticky;

    assign busy    = (round != 4'd0);
    assign round_o = round;
    assign state_o = state;

    // same AES helpers as the clean core
    function [7:0] xtime;
        input [7:0] b;
        xtime = {b[6:0], 1'b0} ^ (b[7] ? 8'h1b : 8'h00);
    endfunction

    function [127:0] shift_rows;
        input [127:0] s;
        integer r, c;
        begin
            for (c = 0; c < 4; c = c + 1)
                for (r = 0; r < 4; r = r + 1)
                    shift_rows[127 - 8*(r + 4*c) -: 8] =
                        s[127 - 8*(r + 4*((c + r) % 4)) -: 8];
        end
    endfunction

    function [31:0] mix_column;
        input [31:0] col;
        reg [7:0] a0, a1, a2, a3;
        begin
            {a0, a1, a2, a3} = col;
            mix_column = {
                xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3,
                a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3,
                a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3),
                (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3)
            };
        end
    endfunction

    function [127:0] mix_columns;
        input [127:0] s;
        mix_columns = { mix_column(s[127:96]), mix_column(s[95:64]),
                        mix_column(s[63:32]),  mix_column(s[31:0]) };
    endfunction

    // parity of each byte in a 128-bit word (bit i = parity of byte i)
    function [15:0] byte_par16;
        input [127:0] s;
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                byte_par16[i] = ^ s[127 - 8*i -: 8];
        end
    endfunction

    // Work out the parity of a MixColumns output column without redoing
    // MixColumns. The two facts we need are parity(2*a) = parity(a) ^ a[7]
    // and parity(3*a) = a[7]; the rest is just the MixColumns matrix.
    function [3:0] mix_col_par;
        input [31:0] col;
        reg [7:0] a0, a1, a2, a3;
        reg p0, p1, p2, p3;
        begin
            {a0, a1, a2, a3} = col;
            p0 = (^a0) ^ a0[7] ^ a1[7]      ^ (^a2) ^ (^a3);
            p1 = (^a0) ^ (^a1) ^ a1[7] ^ a2[7] ^ (^a3);
            p2 = (^a0) ^ (^a1) ^ (^a2) ^ a2[7] ^ a3[7];
            p3 = a0[7] ^ (^a1) ^ (^a2) ^ (^a3) ^ a3[7];
            mix_col_par = {p3, p2, p1, p0};
        end
    endfunction

    // SubBytes on the whole state
    wire [127:0] sub_state;
    genvar gi;
    generate
        for (gi = 0; gi < 16; gi = gi + 1) begin : g_sbox_state
            aes_sbox u_sbox (.in(state[127 - 8*gi -: 8]),
                             .out(sub_state[127 - 8*gi -: 8]));
        end
    endgenerate

    // next round key, expanded on the fly
    wire [31:0] w0 = rkey[127:96];
    wire [31:0] w1 = rkey[95:64];
    wire [31:0] w2 = rkey[63:32];
    wire [31:0] w3 = rkey[31:0];
    wire [31:0] rot_w3 = {w3[23:0], w3[31:24]};
    wire [31:0] sub_rot_w3;
    generate
        for (gi = 0; gi < 4; gi = gi + 1) begin : g_sbox_key
            aes_sbox u_sbox (.in(rot_w3[31 - 8*gi -: 8]),
                             .out(sub_rot_w3[31 - 8*gi -: 8]));
        end
    endgenerate
    wire [31:0] n0 = w0 ^ sub_rot_w3 ^ {rcon, 24'h0};
    wire [31:0] n1 = w1 ^ n0;
    wire [31:0] n2 = w2 ^ n1;
    wire [31:0] n3 = w3 ^ n2;
    wire [127:0] next_rkey = {n0, n1, n2, n3};

    // round datapath
    wire [127:0] sr_state  = shift_rows(sub_state);
    wire [127:0] mc_state  = mix_columns(sr_state);
    wire [127:0] round_out = mc_state ^ next_rkey;   // rounds 1..9
    wire [127:0] final_out = sr_state ^ next_rkey;   // round 10, no MixColumns

    // predicted parity of the next state
    wire [15:0] prk = byte_par16(next_rkey);
    wire [15:0] pmix = { mix_col_par(sr_state[31:0]),
                         mix_col_par(sr_state[63:32]),
                         mix_col_par(sr_state[95:64]),
                         mix_col_par(sr_state[127:96]) };
    wire [15:0] pnext_full  = pmix ^ prk;            // rounds 1..9
    wire [15:0] pnext_final = byte_par16(sr_state) ^ prk;  // round 10

    // compare predicted vs actual parity of the current state
    wire [15:0] pcur    = byte_par16(state);
    wire        err_now = |(pcur ^ pstate);

    always @(posedge clk) begin
        if (!rst_n) begin
            state <= 128'h0; rkey <= 128'h0; rcon <= 8'h01; round <= 4'd0;
            pstate <= 16'h0; err_sticky <= 1'b0;
            ciphertext <= 128'h0; done <= 1'b0; error <= 1'b0;
        end else begin
            done <= 1'b0;
            if (start && !busy) begin
                state      <= plaintext ^ key;
                pstate     <= byte_par16(plaintext ^ key);
                rkey       <= key;
                rcon       <= 8'h01;
                round      <= 4'd1;
                err_sticky <= 1'b0;
                error      <= 1'b0;
            end else if (busy) begin
                rkey <= next_rkey;
                rcon <= xtime(rcon);
                err_sticky <= err_sticky | err_now;   // remember any mismatch
                if (round == 4'd10) begin
                    state      <= final_out;
                    pstate     <= pnext_final;
                    done       <= 1'b1;
                    round      <= 4'd0;
                    error      <= err_sticky | err_now;
                    // blank the output if we saw a fault, so the attacker
                    // gets nothing to work with
                    ciphertext <= (err_sticky | err_now) ? 128'h0 : final_out;
                end else begin
                    state  <= round_out;
                    pstate <= pnext_full;
                    round  <= round + 4'd1;
                end
            end
        end
    end

endmodule
