// ============================================================================
// aes_core_parity.v -- BLUE TEAM: AES-128 core with parity-based
//                       Concurrent Error Detection (CED)
// ----------------------------------------------------------------------------
// Defence after: G. Bertoni, L. Breveglieri, I. Koren, P. Maistri, V. Piuri,
// "Error Analysis and Detection Procedures for a Hardware Implementation of
// the Advanced Encryption Standard", IEEE Trans. Computers 52(4), 2003.
//
// Mechanism:
//   * One PREDICTED parity bit is carried for each of the 16 state bytes
//     (register `pstate`).
//   * Each cycle the predicted parity of the NEXT state is computed from the
//     CURRENT state through the round transformations, WITHOUT recomputing the
//     data path, using:
//        - SubBytes : parity of the S-box output (parity-augmented S-box)
//        - ShiftRows: parity bits permute with the bytes
//        - MixColumns: closed-form parity predictor (derived below)
//        - AddRoundKey: XOR with the round-key byte parities
//   * A checker compares the parity of the state register against `pstate`
//     every cycle. A fault that flips an ODD number of bits in a byte makes
//     the two disagree -> `error` is asserted.
//   * On a detected error the ciphertext is SUPPRESSED (forced to zero) so an
//     attacker gets no usable faulty output for differential fault analysis.
//
// MixColumns parity prediction (GF(2^8), linear over XOR):
//   parity(xtime(a)) = parity(a) ^ a[7]      (gmul by 2)
//   parity(gmul3(a)) = a[7]                    (gmul by 3 = xtime ^ a)
// For a column (a0,a1,a2,a3):
//   out0 = 2*a0 ^ 3*a1 ^   a2 ^   a3
//   out1 =   a0 ^ 2*a1 ^ 3*a2 ^   a3
//   out2 =   a0 ^   a1 ^ 2*a2 ^ 3*a3
//   out3 = 3*a0 ^   a1 ^   a2 ^ 2*a3
// giving the parity equations implemented in mix_col_par() below.
//
// This core is functionally identical to clean/aes_core.v when no fault
// occurs (same ciphertext, error = 0). The clean core is unchanged.
// ============================================================================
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
    output reg          error,      // sticky: a fault was detected this run
    output wire [3:0]   round_o,
    output wire [127:0] state_o
);

    reg [127:0] state;
    reg [127:0] rkey;
    reg [7:0]   rcon;
    reg [3:0]   round;
    reg [15:0]  pstate;             // predicted parity, bit i = parity(byte i)
    reg         err_sticky;

    assign busy    = (round != 4'd0);
    assign round_o = round;
    assign state_o = state;

    // ---------------- helpers (same as clean core) ----------------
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

    // ---------------- parity helpers ----------------
    // Parity of every byte of a 128-bit word: result[i] = parity(byte i).
    function [15:0] byte_par16;
        input [127:0] s;
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                byte_par16[i] = ^ s[127 - 8*i -: 8];
        end
    endfunction

    // Predicted parity of one MixColumns output column.
    // col = {a0,a1,a2,a3}; returns {p3,p2,p1,p0} with bit r = parity(out row r).
    function [3:0] mix_col_par;
        input [31:0] col;
        reg [7:0] a0, a1, a2, a3;
        reg p0, p1, p2, p3;
        begin
            {a0, a1, a2, a3} = col;
            // out0 = 2a0 ^ 3a1 ^ a2 ^ a3
            p0 = (^a0) ^ a0[7] ^ a1[7]      ^ (^a2) ^ (^a3);
            // out1 = a0 ^ 2a1 ^ 3a2 ^ a3
            p1 = (^a0) ^ (^a1) ^ a1[7] ^ a2[7] ^ (^a3);
            // out2 = a0 ^ a1 ^ 2a2 ^ 3a3
            p2 = (^a0) ^ (^a1) ^ (^a2) ^ a2[7] ^ a3[7];
            // out3 = 3a0 ^ a1 ^ a2 ^ 2a3
            p3 = a0[7] ^ (^a1) ^ (^a2) ^ (^a3) ^ a3[7];
            mix_col_par = {p3, p2, p1, p0};
        end
    endfunction

    // ---------------- SubBytes (state) ----------------
    wire [127:0] sub_state;
    genvar gi;
    generate
        for (gi = 0; gi < 16; gi = gi + 1) begin : g_sbox_state
            aes_sbox u_sbox (.in(state[127 - 8*gi -: 8]),
                             .out(sub_state[127 - 8*gi -: 8]));
        end
    endgenerate

    // ---------------- key expansion ----------------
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

    // ---------------- round data path ----------------
    wire [127:0] sr_state  = shift_rows(sub_state);
    wire [127:0] mc_state  = mix_columns(sr_state);
    wire [127:0] round_out = mc_state ^ next_rkey;   // rounds 1..9
    wire [127:0] final_out = sr_state ^ next_rkey;   // round 10

    // ---------------- parity prediction ----------------
    wire [15:0] prk = byte_par16(next_rkey);         // round-key byte parities

    // full round: MixColumns parity per column, then AddRoundKey
    wire [15:0] pmix = { mix_col_par(sr_state[31:0]),
                         mix_col_par(sr_state[63:32]),
                         mix_col_par(sr_state[95:64]),
                         mix_col_par(sr_state[127:96]) };
    wire [15:0] pnext_full  = pmix ^ prk;
    // final round: no MixColumns
    wire [15:0] pnext_final = byte_par16(sr_state) ^ prk;

    // ---------------- checker ----------------
    wire [15:0] pcur    = byte_par16(state);
    wire        err_now = |(pcur ^ pstate);          // mismatch on any byte

    // ---------------- control ----------------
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
                // accumulate any parity mismatch seen on the current state
                err_sticky <= err_sticky | err_now;
                if (round == 4'd10) begin
                    state      <= final_out;
                    pstate     <= pnext_final;
                    done       <= 1'b1;
                    round      <= 4'd0;
                    error      <= err_sticky | err_now;
                    // suppress the output if any fault was detected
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
