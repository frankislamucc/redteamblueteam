`timescale 1ns/1ps
// ============================================================================
// aes_core.v -- CLEAN baseline: iterative AES-128 encryption core
// ----------------------------------------------------------------------------
// * One AES round per clock cycle, round keys expanded on the fly.
// * Latency: 1 cycle (initial AddRoundKey) + 10 round cycles = 11 cycles
//   from `start` to `done`.
// * Byte order follows FIPS-197: byte 0 of the 128-bit word is bits [127:120],
//   and the state is column-major, i.e. state[r][c] = byte (r + 4c).
//
// Written by the team for this assignment (no third-party code).
// ============================================================================
module aes_core (
    input  wire         clk,
    input  wire         rst_n,      // active-low synchronous reset
    input  wire         start,      // pulse high for one cycle to begin
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    output reg  [127:0] ciphertext,
    output reg          done,       // high for one cycle when ciphertext valid
    output wire         busy,
    // Debug/observation ports (useful in waveforms)
    output wire [3:0]   round_o,
    output wire [127:0] state_o
);

    // ------------------------------------------------------------------
    // Registers
    // ------------------------------------------------------------------
    reg [127:0] state;      // AES state
    reg [127:0] rkey;       // current round key
    reg [7:0]   rcon;       // round constant for the next key expansion
    reg [3:0]   round;      // 1..10 while busy, 0 when idle

    assign busy    = (round != 4'd0);
    assign round_o = round;
    assign state_o = state;

    // ------------------------------------------------------------------
    // Helper functions
    // ------------------------------------------------------------------
    function [7:0] xtime;   // multiply by x (i.e. 2) in GF(2^8)
        input [7:0] b;
        xtime = {b[6:0], 1'b0} ^ (b[7] ? 8'h1b : 8'h00);
    endfunction

    // Byte (r + 4c) of a 128-bit state
    function [7:0] get_byte;
        input [127:0] s;
        input integer idx;
        get_byte = s[127 - 8*idx -: 8];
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
        input [31:0] col;   // {a0, a1, a2, a3}, a0 = row 0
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

    // ------------------------------------------------------------------
    // SubBytes on the state: 16 S-box instances
    // ------------------------------------------------------------------
    wire [127:0] sub_state;
    genvar gi;
    generate
        for (gi = 0; gi < 16; gi = gi + 1) begin : g_sbox_state
            aes_sbox u_sbox (.in(state[127 - 8*gi -: 8]),
                             .out(sub_state[127 - 8*gi -: 8]));
        end
    endgenerate

    // ------------------------------------------------------------------
    // Key expansion: 4 S-box instances for SubWord(RotWord(w3))
    // ------------------------------------------------------------------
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

    // ------------------------------------------------------------------
    // Round datapath
    // ------------------------------------------------------------------
    wire [127:0] sr_state    = shift_rows(sub_state);
    wire [127:0] mc_state    = mix_columns(sr_state);
    wire [127:0] round_out   = mc_state ^ next_rkey;   // rounds 1..9
    wire [127:0] final_out   = sr_state ^ next_rkey;   // round 10 (no MixColumns)

    // ------------------------------------------------------------------
    // Control
    // ------------------------------------------------------------------
    always @(posedge clk) begin
        if (!rst_n) begin
            state      <= 128'h0;
            rkey       <= 128'h0;
            rcon       <= 8'h01;
            round      <= 4'd0;
            ciphertext <= 128'h0;
            done       <= 1'b0;
        end else begin
            done <= 1'b0;
            if (start && !busy) begin
                state <= plaintext ^ key;       // initial AddRoundKey
                rkey  <= key;
                rcon  <= 8'h01;
                round <= 4'd1;
            end else if (busy) begin
                rkey <= next_rkey;
                rcon <= xtime(rcon);
                if (round == 4'd10) begin
                    state      <= final_out;
                    ciphertext <= final_out;
                    done       <= 1'b1;
                    round      <= 4'd0;
                end else begin
                    state <= round_out;
                    round <= round + 4'd1;
                end
            end
        end
    end

endmodule
