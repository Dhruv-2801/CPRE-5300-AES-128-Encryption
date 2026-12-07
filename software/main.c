
#include "xil_io.h"
#include "xil_types.h"
#include "xtime_l.h"

int software_benchmark(void);

#define AES_BASE  0x43C00000U
#define AES_CTRL  0x00U
#define AES_PT0   0x04U
#define AES_KEY0  0x14U
#define AES_CT0   0x24U

#define AES_DONE     0x02U
#define TIMEOUT      1000000U
#define NUM_TESTS    1000U

// Benchmark results (inspect in Vitis Expressions)
volatile u32 tests_completed = 0;
volatile u32 tests_passed = 0;
volatile u32 tests_failed = 0;
volatile u32 timeout_errors = 0;

volatile u64 total_ticks = 0;
volatile u64 min_ticks = ~((u64)0);
volatile u64 max_ticks = 0;

volatile double avg_us = 0.0;
volatile double min_us = 0.0;
volatile double max_us = 0.0;

volatile u32 ciphertext[4] = {0};
volatile u32 status = 0;
volatile u32 benchmark_pass = 0;

const u32 plaintext[4] = {
    0x00112233U, 0x44556677U,
    0x8899AABBU, 0xCCDDEEFFU
};

const u32 key[4] = {
    0x00010203U, 0x04050607U,
    0x08090A0BU, 0x0C0D0E0FU
};

const u32 expected[4] = {
    0x69C4E0D8U, 0x6A7B0430U,
    0xD8CDB780U, 0x70B4C55AU
};

// One complete ARM-to-FPGA encryption transaction
static int aes_encrypt(u64 *elapsed_ticks)
{
    XTime start_time, end_time;
    u32 count;
    int correct = 1;

    XTime_GetTime(&start_time);

    // Write 128-bit plaintext and key
    for (int i = 0; i < 4; i++) {
        Xil_Out32(AES_BASE + AES_PT0 + 4U*i,
                  plaintext[i]);

        Xil_Out32(AES_BASE + AES_KEY0 + 4U*i,
                  key[i]);
    }

    // Start AES encryption
    Xil_Out32(AES_BASE + AES_CTRL, 1U);

    // Poll completion status
    status = 0;
    for (count = 0; count < TIMEOUT; count++) {
        status = Xil_In32(AES_BASE + AES_CTRL);

        if (status & AES_DONE) {
            break;
        }
    }

    if (!(status & AES_DONE)) {
        XTime_GetTime(&end_time);
        *elapsed_ticks = end_time - start_time;
        return -1;
    }

    // Read 128-bit ciphertext
    for (int i = 0; i < 4; i++) {
        ciphertext[i] =
            Xil_In32(AES_BASE + AES_CT0 + 4U*i);
    }

    XTime_GetTime(&end_time);
    *elapsed_ticks = end_time - start_time;

    // Verify ciphertext outside timed region
    for (int i = 0; i < 4; i++) {
        if (ciphertext[i] != expected[i]) {
            correct = 0;
        }
    }

    return correct ? 1 : 0;
}

int main(void)
{
    u64 ticks;
    int result;

    // Warm-up transaction (not counted)
    result = aes_encrypt(&ticks);

    if (result != 1) {
        tests_failed = 1;
        if (result == -1) {
            timeout_errors = 1;
        }

        while (1) {
            // Warm-up failed
        }
    }

    // Run 1,000 encryption tests
    for (u32 i = 0; i < NUM_TESTS; i++) {

        result = aes_encrypt(&ticks);

        tests_completed++;

        if (result == 1) {
            tests_passed++;
        } else {
            tests_failed++;

            if (result == -1) {
                timeout_errors++;
            }
        }

        total_ticks += ticks;

        if (ticks < min_ticks) {
            min_ticks = ticks;
        }

        if (ticks > max_ticks) {
            max_ticks = ticks;
        }
    }

    // Convert timer ticks to microseconds
    if (tests_completed > 0) {
        avg_us =
            ((double)total_ticks * 1000000.0) /
            ((double)COUNTS_PER_SECOND *
             (double)tests_completed);

        min_us =
            ((double)min_ticks * 1000000.0) /
            (double)COUNTS_PER_SECOND;

        max_us =
            ((double)max_ticks * 1000000.0) /
            (double)COUNTS_PER_SECOND;
    }

    benchmark_pass =
        (tests_passed == NUM_TESTS &&
         tests_failed == 0);

    software_benchmark();
     while (1) {
        // Set breakpoint here

    }

    return 0;
}
