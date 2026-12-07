-- Self-checking AES-128 testbench (10 vectors)
-- Reference: NIST FIPS 197 example and independently calculated AES-128-ECB
-- block-cipher reference ciphertexts using OpenSSL.
-- This exercises the stand-alone AES encryption block, not AXI/ZedBoard.
-- Simulation command: ghdl -a --std=08 aes128_top.vhd tb_aes128.vhd
--                     ghdl -e --std=08 tb_aes128
--                     ghdl -r --std=08 tb_aes128 --assert-level=error

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use std.env.all;

entity tb_aes128 is
end entity;

architecture sim of tb_aes128 is
    constant CLK_PERIOD : time := 10 ns;
    signal clk : std_logic := '0';
    signal rst : std_logic := '1';
    signal start : std_logic := '0';
    signal plaintext, key, ciphertext : std_logic_vector(127 downto 0) := (others => '0');
    signal busy, done : std_logic;

    type testcase_t is record
        p : std_logic_vector(127 downto 0);
        k : std_logic_vector(127 downto 0);
        c : std_logic_vector(127 downto 0);
    end record;
    type testcases_t is array (natural range <>) of testcase_t;
    constant CASES : testcases_t := (
        0 => (p => x"00112233445566778899AABBCCDDEEFF",
              k => x"000102030405060708090A0B0C0D0E0F",
              c => x"69C4E0D86A7B0430D8CDB78070B4C55A"),
        1 => (p => x"00000000000000000000000000000000",
              k => x"00000000000000000000000000000000",
              c => x"66E94BD4EF8A2C3B884CFA59CA342B2E"),
        2 => (p => x"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
              k => x"00000000000000000000000000000000",
              c => x"3F5B8CC9EA855A0AFA7347D23E8D664E"),
        3 => (p => x"00000000000000000000000000000000",
              k => x"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
              c => x"A1F6258C877D5FCD8964484538BFC92C"),
        4 => (p => x"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
              k => x"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
              c => x"BCBF217CB280CF30B2517052193AB979"),
        5 => (p => x"00000000000000000000000000000001",
              k => x"00000000000000000000000000000000",
              c => x"58E2FCCEFA7E3061367F1D57A4E7455A"),
        6 => (p => x"00000000000000000000000000000000",
              k => x"00000000000000000000000000000001",
              c => x"0545AAD56DA2A97C3663D1432A3D1C84"),
        7 => (p => x"0123456789ABCDEFFEDCBA9876543210",
              k => x"00112233445566778899AABBCCDDEEFF",
              c => x"5BE121322E8737863D5B8229A71DB4B0"),
        8 => (p => x"6BC1BEE22E409F96E93D7E117393172A",
              k => x"2B7E151628AED2A6ABF7158809CF4F3C",
              c => x"3AD77BB40D7A3660A89ECAF32466EF97"),
        9 => (p => x"AE2D8A571E03AC9C9EB76FAC45AF8E51",
              k => x"2B7E151628AED2A6ABF7158809CF4F3C",
              c => x"F5D3D58503B9699DE785895A96FDBAAF")
    );
begin
    clk <= not clk after CLK_PERIOD/2;
    dut : entity work.aes128_top
        port map (clk => clk, rst => rst, start => start,
                  plaintext => plaintext, key => key,
                  ciphertext => ciphertext, busy => busy, done => done);

    stimulus : process
        variable cycles : integer;
    begin
        wait until rising_edge(clk);
        wait until rising_edge(clk);
        wait for 1 ns;
        rst <= '0';
        wait until rising_edge(clk);
        wait for 1 ns;

        for i in CASES'range loop
            assert busy = '0' report "Core busy before test" severity failure;
            plaintext <= CASES(i).p;
            key <= CASES(i).k;
            start <= '1';
            wait until rising_edge(clk);
            wait for 1 ns;
            start <= '0';
            assert busy = '1' report "busy not asserted" severity failure;
            cycles := 0;
            while done /= '1' and cycles < 12 loop
                wait until rising_edge(clk);
                wait for 1 ns;
                cycles := cycles + 1;
            end loop;
            assert done = '1' report "Timeout waiting for done on case " & integer'image(i) severity failure;
            assert cycles = 10 report "Unexpected round count for case " & integer'image(i) severity failure;
            assert ciphertext = CASES(i).c
                report "Incorrect ciphertext for test case " & integer'image(i) severity failure;
            assert busy = '0' report "busy not cleared" severity failure;
            report "PASS: test case " & integer'image(i) severity note;
            wait until rising_edge(clk);
            wait for 1 ns;
            assert done = '0' report "done must be single-cycle pulse" severity failure;
        end loop;
        report "ALL 10 AES-128 TEST CASES PASSED" severity note;
        stop;
        wait;
    end process;
end architecture;
