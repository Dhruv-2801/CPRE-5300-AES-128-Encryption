-- AES-128 iterative encryption top module (10 clock cycles per block)
-- Project: CPRE 530, FPGA Based AES-128 Hardware Cryptography Accelerator
-- Algorithm reference: NIST FIPS 197 (updated 2023), sections 5.1 and 5.2.
-- This file implements the AES-128 *block cipher only*, not AES-GCM/TLS.
-- Compatible with VHDL-2008. Uses one round transformation per clock cycle.
-- This is a stand-alone accelerator core: an AXI wrapper is NOT included.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity aes128_top is
    port (
        clk        : in  std_logic;
        rst        : in  std_logic;  -- active-high synchronous reset
        start      : in  std_logic;  -- sample plaintext/key when idle
        plaintext  : in  std_logic_vector(127 downto 0);
        key        : in  std_logic_vector(127 downto 0);
        ciphertext : out std_logic_vector(127 downto 0);
        busy       : out std_logic;
        done       : out std_logic   -- one-clock pulse when output valid
    );
end entity aes128_top;

architecture rtl of aes128_top is
    subtype byte_t is std_logic_vector(7 downto 0);
    type sbox_t is array (0 to 255) of byte_t;
    -- NIST AES forward substitution box.
    constant SBOX : sbox_t := (
        0 => x"63", 1 => x"7C", 2 => x"77", 3 => x"7B", 4 => x"F2", 5 => x"6B", 6 => x"6F", 7 => x"C5",
        8 => x"30", 9 => x"01", 10 => x"67", 11 => x"2B", 12 => x"FE", 13 => x"D7", 14 => x"AB", 15 => x"76",
        16 => x"CA", 17 => x"82", 18 => x"C9", 19 => x"7D", 20 => x"FA", 21 => x"59", 22 => x"47", 23 => x"F0",
        24 => x"AD", 25 => x"D4", 26 => x"A2", 27 => x"AF", 28 => x"9C", 29 => x"A4", 30 => x"72", 31 => x"C0",
        32 => x"B7", 33 => x"FD", 34 => x"93", 35 => x"26", 36 => x"36", 37 => x"3F", 38 => x"F7", 39 => x"CC",
        40 => x"34", 41 => x"A5", 42 => x"E5", 43 => x"F1", 44 => x"71", 45 => x"D8", 46 => x"31", 47 => x"15",
        48 => x"04", 49 => x"C7", 50 => x"23", 51 => x"C3", 52 => x"18", 53 => x"96", 54 => x"05", 55 => x"9A",
        56 => x"07", 57 => x"12", 58 => x"80", 59 => x"E2", 60 => x"EB", 61 => x"27", 62 => x"B2", 63 => x"75",
        64 => x"09", 65 => x"83", 66 => x"2C", 67 => x"1A", 68 => x"1B", 69 => x"6E", 70 => x"5A", 71 => x"A0",
        72 => x"52", 73 => x"3B", 74 => x"D6", 75 => x"B3", 76 => x"29", 77 => x"E3", 78 => x"2F", 79 => x"84",
        80 => x"53", 81 => x"D1", 82 => x"00", 83 => x"ED", 84 => x"20", 85 => x"FC", 86 => x"B1", 87 => x"5B",
        88 => x"6A", 89 => x"CB", 90 => x"BE", 91 => x"39", 92 => x"4A", 93 => x"4C", 94 => x"58", 95 => x"CF",
        96 => x"D0", 97 => x"EF", 98 => x"AA", 99 => x"FB", 100 => x"43", 101 => x"4D", 102 => x"33", 103 => x"85",
        104 => x"45", 105 => x"F9", 106 => x"02", 107 => x"7F", 108 => x"50", 109 => x"3C", 110 => x"9F", 111 => x"A8",
        112 => x"51", 113 => x"A3", 114 => x"40", 115 => x"8F", 116 => x"92", 117 => x"9D", 118 => x"38", 119 => x"F5",
        120 => x"BC", 121 => x"B6", 122 => x"DA", 123 => x"21", 124 => x"10", 125 => x"FF", 126 => x"F3", 127 => x"D2",
        128 => x"CD", 129 => x"0C", 130 => x"13", 131 => x"EC", 132 => x"5F", 133 => x"97", 134 => x"44", 135 => x"17",
        136 => x"C4", 137 => x"A7", 138 => x"7E", 139 => x"3D", 140 => x"64", 141 => x"5D", 142 => x"19", 143 => x"73",
        144 => x"60", 145 => x"81", 146 => x"4F", 147 => x"DC", 148 => x"22", 149 => x"2A", 150 => x"90", 151 => x"88",
        152 => x"46", 153 => x"EE", 154 => x"B8", 155 => x"14", 156 => x"DE", 157 => x"5E", 158 => x"0B", 159 => x"DB",
        160 => x"E0", 161 => x"32", 162 => x"3A", 163 => x"0A", 164 => x"49", 165 => x"06", 166 => x"24", 167 => x"5C",
        168 => x"C2", 169 => x"D3", 170 => x"AC", 171 => x"62", 172 => x"91", 173 => x"95", 174 => x"E4", 175 => x"79",
        176 => x"E7", 177 => x"C8", 178 => x"37", 179 => x"6D", 180 => x"8D", 181 => x"D5", 182 => x"4E", 183 => x"A9",
        184 => x"6C", 185 => x"56", 186 => x"F4", 187 => x"EA", 188 => x"65", 189 => x"7A", 190 => x"AE", 191 => x"08",
        192 => x"BA", 193 => x"78", 194 => x"25", 195 => x"2E", 196 => x"1C", 197 => x"A6", 198 => x"B4", 199 => x"C6",
        200 => x"E8", 201 => x"DD", 202 => x"74", 203 => x"1F", 204 => x"4B", 205 => x"BD", 206 => x"8B", 207 => x"8A",
        208 => x"70", 209 => x"3E", 210 => x"B5", 211 => x"66", 212 => x"48", 213 => x"03", 214 => x"F6", 215 => x"0E",
        216 => x"61", 217 => x"35", 218 => x"57", 219 => x"B9", 220 => x"86", 221 => x"C1", 222 => x"1D", 223 => x"9E",
        224 => x"E1", 225 => x"F8", 226 => x"98", 227 => x"11", 228 => x"69", 229 => x"D9", 230 => x"8E", 231 => x"94",
        232 => x"9B", 233 => x"1E", 234 => x"87", 235 => x"E9", 236 => x"CE", 237 => x"55", 238 => x"28", 239 => x"DF",
        240 => x"8C", 241 => x"A1", 242 => x"89", 243 => x"0D", 244 => x"BF", 245 => x"E6", 246 => x"42", 247 => x"68",
        248 => x"41", 249 => x"99", 250 => x"2D", 251 => x"0F", 252 => x"B0", 253 => x"54", 254 => x"BB", 255 => x"16"
    );

    -- Byte 0 is bits 127:120. AES state order is column-major:
    -- byte index = 4 * column + row.
    function get_byte(s : std_logic_vector(127 downto 0); i : natural) return byte_t is
    begin
        return s(127 - 8*i downto 120 - 8*i);
    end function;

    function sub_word(w : std_logic_vector(31 downto 0)) return std_logic_vector is
        variable o : std_logic_vector(31 downto 0);
    begin
        for i in 0 to 3 loop
            o(31-8*i downto 24-8*i) := SBOX(to_integer(unsigned(w(31-8*i downto 24-8*i))));
        end loop;
        return o;
    end function;

    function sub_bytes(s : std_logic_vector(127 downto 0)) return std_logic_vector is
        variable o : std_logic_vector(127 downto 0);
    begin
        for i in 0 to 15 loop
            o(127-8*i downto 120-8*i) := SBOX(to_integer(unsigned(get_byte(s,i))));
        end loop;
        return o;
    end function;

    function shift_rows(s : std_logic_vector(127 downto 0)) return std_logic_vector is
        variable o : std_logic_vector(127 downto 0);
    begin
        for col in 0 to 3 loop
            for row in 0 to 3 loop
                o(127-8*(4*col+row) downto 120-8*(4*col+row)) :=
                    get_byte(s, 4*((col+row) mod 4)+row);
            end loop;
        end loop;
        return o;
    end function;

    function xtime(b : byte_t) return byte_t is
        variable o : byte_t;
    begin
        o := b(6 downto 0) & '0';
        if b(7) = '1' then
            o := o xor x"1B";
        end if;
        return o;
    end function;

    function mix_columns(s : std_logic_vector(127 downto 0)) return std_logic_vector is
        variable o : std_logic_vector(127 downto 0);
        variable a0,a1,a2,a3 : byte_t;
        variable b0,b1,b2,b3 : byte_t;
    begin
        for col in 0 to 3 loop
            a0 := get_byte(s,4*col);
            a1 := get_byte(s,4*col+1);
            a2 := get_byte(s,4*col+2);
            a3 := get_byte(s,4*col+3);
            b0 := xtime(a0) xor (xtime(a1) xor a1) xor a2 xor a3;
            b1 := a0 xor xtime(a1) xor (xtime(a2) xor a2) xor a3;
            b2 := a0 xor a1 xor xtime(a2) xor (xtime(a3) xor a3);
            b3 := (xtime(a0) xor a0) xor a1 xor a2 xor xtime(a3);
            o(127-32*col downto 120-32*col) := b0;
            o(119-32*col downto 112-32*col) := b1;
            o(111-32*col downto 104-32*col) := b2;
            o(103-32*col downto 96-32*col) := b3;
        end loop;
        return o;
    end function;

    -- Given AES-128 round key r-1, derive key r (r = 1..10).
    function next_round_key(k : std_logic_vector(127 downto 0);
                            r : integer) return std_logic_vector is
        variable w0,w1,w2,w3,t : std_logic_vector(31 downto 0);
        variable rcon : byte_t := x"01";
    begin
        w0 := k(127 downto 96);
        w1 := k(95 downto 64);
        w2 := k(63 downto 32);
        w3 := k(31 downto 0);
        -- Constant-size round-constant lookup for FPGA synthesis.
        case r is
            when 1  => rcon := x"01";
            when 2  => rcon := x"02";
            when 3  => rcon := x"04";
            when 4  => rcon := x"08";
            when 5  => rcon := x"10";
            when 6  => rcon := x"20";
            when 7  => rcon := x"40";
            when 8  => rcon := x"80";
            when 9  => rcon := x"1B";
            when 10 => rcon := x"36";
            when others => rcon := x"00";
        end case;
        t := sub_word(w3(23 downto 0) & w3(31 downto 24));
        t(31 downto 24) := t(31 downto 24) xor rcon;
        w0 := w0 xor t;
        w1 := w1 xor w0;
        w2 := w2 xor w1;
        w3 := w3 xor w2;
        return w0 & w1 & w2 & w3;
    end function;

    signal state_reg      : std_logic_vector(127 downto 0) := (others => '0');
    signal round_key_reg  : std_logic_vector(127 downto 0) := (others => '0');
    signal ciphertext_reg : std_logic_vector(127 downto 0) := (others => '0');
    signal round_idx      : integer range 1 to 10 := 1;
    signal busy_reg       : std_logic := '0';
    signal done_reg       : std_logic := '0';

begin
    ciphertext <= ciphertext_reg;
    busy <= busy_reg;
    done <= done_reg;

    process(clk)
        variable nk : std_logic_vector(127 downto 0);
        variable ns : std_logic_vector(127 downto 0);
    begin
        if rising_edge(clk) then
            done_reg <= '0';
            if rst = '1' then
                state_reg <= (others => '0');
                round_key_reg <= (others => '0');
                ciphertext_reg <= (others => '0');
                round_idx <= 1;
                busy_reg <= '0';
            elsif busy_reg = '0' then
                if start = '1' then
                    -- AES initial AddRoundKey (key 0).
                    state_reg <= plaintext xor key;
                    round_key_reg <= key;
                    round_idx <= 1;
                    busy_reg <= '1';
                end if;
            else
                nk := next_round_key(round_key_reg, round_idx);
                ns := shift_rows(sub_bytes(state_reg));
                if round_idx /= 10 then
                    ns := mix_columns(ns);
                end if;
                ns := ns xor nk;
                state_reg <= ns;
                round_key_reg <= nk;
                if round_idx = 10 then
                    ciphertext_reg <= ns;
                    busy_reg <= '0';
                    done_reg <= '1';
                else
                    round_idx <= round_idx + 1;
                end if;
            end if;
        end if;
    end process;
end architecture rtl;