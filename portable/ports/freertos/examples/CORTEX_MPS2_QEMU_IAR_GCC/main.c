/*
 * FreeRTOS V202212.00
 * Copyright (C) 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * https://www.FreeRTOS.org
 * https://github.com/FreeRTOS
 *
 */


// ML-DSA integration test for the FreeRTOS MPS2 AN385 / Cortex-M3 QEMU demo.
#include "FreeRTOS.h"
#include "task.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <trcRecorder.h>
#include "ml_dsa.h"

/* printf() output uses the UART.  These constants define the addresses of the
 * required UART registers. */
#define UART0_ADDRESS                         ( 0x40004000UL )
#define UART0_DATA                            ( *( ( ( volatile uint32_t * ) ( UART0_ADDRESS + 0UL ) ) ) )
#define UART0_STATE                           ( *( ( ( volatile uint32_t * ) ( UART0_ADDRESS + 4UL ) ) ) )
#define UART0_CTRL                            ( *( ( ( volatile uint32_t * ) ( UART0_ADDRESS + 8UL ) ) ) )
#define UART0_BAUDDIV                         ( *( ( ( volatile uint32_t * ) ( UART0_ADDRESS + 16UL ) ) ) )
#define TX_BUFFER_MASK                        ( 1UL )


#define TEST_STACK_DEPTH 1024 /* Cortex-M3: 4096 bytes, initial test budget. */
#define TEST_ITERATIONS 1000u

static void prvUARTInit(void);
static void ml_dsa_test_task(void *argument);

/* TEST ONLY: reproducible xorshift32, NOT cryptographically secure entropy.
 * Used by one test task; never use this callback for production keys or signatures. */
static int test_entropy(void *buf, size_t len)
{
    static uint32_t state = 0x6d2b79f5u;
    uint8_t *output = buf;

    if (buf == NULL) { return -1; }
    for (size_t i = 0; i < len; ++i)
    {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        output[i] = (uint8_t)state;
    }
    return 0;
}

/* Save the key-generation seed to exercise the seed-import API as well. */
static u8 test_seed[ML_DSA_32_BYTES];

static int test_keygen_entropy(void *buf, size_t len)
{
    if (len != sizeof(test_seed) || test_entropy(buf, len) != 0) { return -1; }
    memcpy(test_seed, buf, len);
    return 0;
}

int main(void)
{
#if (configUSE_TRACE_FACILITY == 1)
    xTraceInitialize();
    xTraceEnable(TRC_START);
    xTraceTimestampSetPeriod(configCPU_CLOCK_HZ / configTICK_RATE_HZ);
#endif
    prvUARTInit();

    BaseType_t result = xTaskCreate(ml_dsa_test_task, "ML-DSA", TEST_STACK_DEPTH, NULL, tskIDLE_PRIORITY + 1, NULL);
    if (result != pdPASS)
    {
        printf("Failed to create ML-DSA task\r\n");
        for (;;) {}
    }
    vTaskStartScheduler();
    printf("FAIL: scheduler returned\r\n");
    for (;;) {}
}

/* Test all nine public API functions in every iteration. */
static void ml_dsa_test_task(void *argument)
{
    (void)argument;

    static const struct {
        u8 level;
        size_t size_pk;
        size_t size_sk;
        size_t size_sig;
        const char *name;
    } test_cases[] = {
        { 44, ML_DSA_44_SIZE_PK, ML_DSA_44_SIZE_SK, ML_DSA_44_SIZE_SIG, "ML-DSA-44" },
        { 65, ML_DSA_65_SIZE_PK, ML_DSA_65_SIZE_SK, ML_DSA_65_SIZE_SIG, "ML-DSA-65" },
        { 87, ML_DSA_87_SIZE_PK, ML_DSA_87_SIZE_SK, ML_DSA_87_SIZE_SIG, "ML-DSA-87" }
    };
    static const u8 context[] = "FreeRTOS ML-DSA test";

    for (size_t level_index = 0; level_index < sizeof(test_cases) / sizeof(test_cases[0]); ++level_index)
    {
        const u8 level = test_cases[level_index].level;
        const size_t size_pk = test_cases[level_index].size_pk;
        const size_t size_sk = test_cases[level_index].size_sk;
        const size_t size_sig = test_cases[level_index].size_sig;
        const char *name = test_cases[level_index].name;

        printf("Testing %s: %u iterations\r\n", name, (unsigned int)TEST_ITERATIONS);

        for (size_t i = 0; i < TEST_ITERATIONS; ++i)
        {
            u8 *pk = NULL, *imported_pk = NULL, *sk = NULL, *sig = NULL;
            struct ml_dsa_keys *keys = NULL;
            struct ml_dsa_verify_ctx *pool = NULL;
            u8 msg[32];
            const char *failed_step = NULL;
            int ret = 0;

            // 500 iterations per option at each parameter set
            const bool import_seed = (i % 2u) != 0u;
            const u8 deterministic = (u8)((i / 2u) % 2u);
            const bool fixed_pk = ((i / 4u) % 2u) != 0u;
            const u8 prehash = ((i / 5u) % 2u) ? 2u : 0u; // SHAKE256 or pure ML-DSA

            do
            {
                failed_step = "pvPortMalloc(test buffers)";
                pk = pvPortMalloc(size_pk);
                imported_pk = pvPortMalloc(size_pk);
                sk = pvPortMalloc(size_sk);
                sig = pvPortMalloc(size_sig);
                if(!pk || !imported_pk || !sk || !sig) { break; }

                failed_step = "test_entropy(message)";
                ret = test_entropy(msg, sizeof(msg));
                if(ret != 0) { break; }

                failed_step = "ml_dsa_create_keys";
                keys = ml_dsa_create_keys(level, test_keygen_entropy);
                if(!keys) { break; }

                failed_step = "ml_dsa_get_pk";
                ret = ml_dsa_get_pk(keys, pk, size_pk);
                if(ret != (int)size_pk) { break; }

                failed_step = "ml_dsa_get_sk";
                ret = ml_dsa_get_sk(keys, sk, size_sk);
                if(ret != (int)size_sk) { break; }

                // Never keep two signing contexts alive at the same time
                ml_dsa_destroy_struct_keys(keys);
                keys = NULL;
                ret = 0;

                failed_step = import_seed ? "ml_dsa_create_keys_object_from_imported_sk(seed)" : "ml_dsa_create_keys_object_from_imported_sk(sk)";
                keys = ml_dsa_create_keys_object_from_imported_sk(import_seed ? test_seed : sk, import_seed ? sizeof(test_seed) : size_sk, level);
                if(!keys) { break; }

                failed_step = "ml_dsa_get_pk(imported)";
                ret = ml_dsa_get_pk(keys, imported_pk, size_pk);
                if(ret != (int)size_pk) { break; }
                failed_step = "imported public key differs";
                ret = 0;
                if(memcmp(pk, imported_pk, size_pk) != 0) { break; }

                // Check that both import paths reproduce the serialized secret key.
                failed_step = "ml_dsa_get_sk(imported)";
                u8 *imported_sk = pvPortMalloc(size_sk);
                if(!imported_sk) { break; }
                ret = ml_dsa_get_sk(keys, imported_sk, size_sk);
                bool same_sk = (ret == (int)size_sk) && (memcmp(sk, imported_sk, size_sk) == 0);
                ml_dsa_memzero(imported_sk, size_sk);
                vPortFree(imported_sk);
                if (!same_sk) { break; }

                ml_dsa_memzero(sk, size_sk);
                ml_dsa_memzero(test_seed, sizeof(test_seed));
                vPortFree(sk);
                sk = NULL;
                vPortFree(imported_pk);
                imported_pk = NULL;

                failed_step = "ml_dsa_sign";
                ret = ml_dsa_sign(keys, msg, sizeof(msg), context, sizeof(context) - 1u, sig, size_sig, prehash, deterministic, deterministic ? NULL : test_entropy);
                if(ret != 0) { break; }

                // Release signing memory before allocating verification memory.
                ml_dsa_destroy_struct_keys(keys);
                keys = NULL;

                failed_step = "ml_dsa_verify(standalone)";
                ret = ml_dsa_verify(NULL, pk, size_pk, msg, sizeof(msg), context, sizeof(context) - 1u, sig, size_sig, prehash);
                if (ret != 0) { break; }

                failed_step = fixed_pk ? "ml_dsa_alloc_verify_pool(fixed pk)" : "ml_dsa_alloc_verify_pool(variable pk)";
                pool = ml_dsa_alloc_verify_pool(level, 1, fixed_pk ? pk : NULL, fixed_pk ? size_pk : 0u);
                if (!pool) { break; }

                const u8 *verify_pk = fixed_pk ? NULL : pk;
                const size_t verify_pk_len = fixed_pk ? 0u : size_pk;

                // Reject a modified message, then reuse the same slot successfully
                failed_step = "ml_dsa_verify(modified message)";
                msg[0] ^= 1u;
                ret = ml_dsa_verify(pool, verify_pk, verify_pk_len, msg, sizeof(msg), context, sizeof(context) - 1u, sig, size_sig, prehash);
                msg[0] ^= 1u;
                if(ret != -ML_DSA_EBADSIG) { break; }

                failed_step = "ml_dsa_verify(pool, valid message)";
                ret = ml_dsa_verify(pool, verify_pk, verify_pk_len, msg, sizeof(msg), context, sizeof(context) - 1u, sig, size_sig, prehash);
                if(ret != 0) { break; }

                failed_step = NULL;
            }
            while (0);

            // Clean up both success and failure paths
            ml_dsa_destroy_struct_keys(keys);
            destructor_verify_pool(pool);
            ml_dsa_memzero(test_seed, sizeof(test_seed));
            if(sk) { ml_dsa_memzero(sk, size_sk); vPortFree(sk); }
            if(sig) { vPortFree(sig); }
            if(imported_pk) { vPortFree(imported_pk); }
            if(pk) { vPortFree(pk); }

            if (failed_step != NULL)
            {
                printf("FAIL %s, iteration %u: %s (ret=%d)\r\n", name, (unsigned int)(i + 1u), failed_step, ret);
                goto test_failed;
            }

            if ((i + 1u) % 100u == 0u)
            {
                printf("%s: %u/%u OK\r\n", name, (unsigned int)(i + 1u), (unsigned int)TEST_ITERATIONS);
            }
        }
        printf("PASS %s\r\n", name);
        printf("Minimum ever free heap: %u bytes\r\n", (unsigned int)xPortGetMinimumEverFreeHeapSize());
#if (INCLUDE_uxTaskGetStackHighWaterMark == 1)
        printf("Minimum unused task stack: %u bytes\r\n", (unsigned int)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)));
#endif
    }
    printf("PASS: all ML-DSA parameter sets and all nine API functions\r\n");
    goto test_finished;

test_failed:
    printf("FAIL: ML-DSA QEMU reference test aborted\r\n");

test_finished:
    for (;;) { vTaskDelay(portMAX_DELAY); }
}

void vApplicationMallocFailedHook( void )
{
    /* vApplicationMallocFailedHook() will only be called if
     * configUSE_MALLOC_FAILED_HOOK is set to 1 in FreeRTOSConfig.h.  It is a hook
     * function that will get called if a call to pvPortMalloc() fails.
     * pvPortMalloc() is called internally by the kernel whenever a task, queue,
     * timer or semaphore is created using the dynamic allocation (as opposed to
     * static allocation) option.  It is also called by various parts of the
     * demo application.  If heap_1.c, heap_2.c or heap_4.c is being used, then the
     * size of the	heap available to pvPortMalloc() is defined by
     * configTOTAL_HEAP_SIZE in FreeRTOSConfig.h, and the xPortGetFreeHeapSize()
     * API function can be used to query the size of free heap space that remains
     * (although it does not provide information on how the remaining heap might be
     * fragmented).  See http://www.freertos.org/a00111.html for more
     * information. */
    printf( "\r\n\r\nMalloc failed\r\n" );
    portDISABLE_INTERRUPTS();

    for( ; ; )
    {
    }
}
/*-----------------------------------------------------------*/

void vApplicationIdleHook( void )
{
    /* vApplicationIdleHook() will only be called if configUSE_IDLE_HOOK is set
     * to 1 in FreeRTOSConfig.h.  It will be called on each iteration of the idle
     * task.  It is essential that code added to this hook function never attempts
     * to block in any way (for example, call xQueueReceive() with a block time
     * specified, or call vTaskDelay()).  If application tasks make use of the
     * vTaskDelete() API function to delete themselves then it is also important
     * that vApplicationIdleHook() is permitted to return to its calling function,
     * because it is the responsibility of the idle task to clean up memory
     * allocated by the kernel to any task that has since deleted itself. */
}
/*-----------------------------------------------------------*/

void vApplicationStackOverflowHook( TaskHandle_t pxTask,
                                    char * pcTaskName )
{
    ( void ) pcTaskName;
    ( void ) pxTask;

    /* Run time stack overflow checking is performed if
     * configCHECK_FOR_STACK_OVERFLOW is defined to 1 or 2.  This hook
     * function is called if a stack overflow is detected. */
    printf( "\r\n\r\nStack overflow in %s\r\n", pcTaskName );
    portDISABLE_INTERRUPTS();

    for( ; ; )
    {
    }
}
/*-----------------------------------------------------------*/

void vApplicationTickHook( void )
{
    /* This function will be called by each tick interrupt if
    * configUSE_TICK_HOOK is set to 1 in FreeRTOSConfig.h.  User code can be
    * added here, but the tick hook is called from an interrupt context, so
    * code must not attempt to block, and only the interrupt safe FreeRTOS API
    * functions can be used (those that end in FromISR()). */


}
/*-----------------------------------------------------------*/

void vApplicationDaemonTaskStartupHook( void )
{
    /* This function will be called once only, when the daemon task starts to
     * execute (sometimes called the timer task).  This is useful if the
     * application includes initialisation code that would benefit from executing
     * after the scheduler has been started. */
	 
#if (configUSE_TRACE_FACILITY == 1)
    xTraceEnable(TRC_START);
#endif
}
/*-----------------------------------------------------------*/

void vAssertCalled( const char * pcFileName,
                    uint32_t ulLine )
{
    volatile uint32_t ulSetToNonZeroInDebuggerToContinue = 0;

    /* Called if an assertion passed to configASSERT() fails.  See
     * http://www.freertos.org/a00110.html#configASSERT for more information. */

    printf( "ASSERT! Line %d, file %s\r\n", ( int ) ulLine, pcFileName );

    taskENTER_CRITICAL();
    {
        /* You can step out of this function to debug the assertion by using
         * the debugger to set ulSetToNonZeroInDebuggerToContinue to a non-zero
         * value. */
        while( ulSetToNonZeroInDebuggerToContinue == 0 )
        {
            __asm volatile ( "NOP" );
            __asm volatile ( "NOP" );
        }
    }
    taskEXIT_CRITICAL();
}
/*-----------------------------------------------------------*/

/* configUSE_STATIC_ALLOCATION is set to 1, so the application must provide an
 * implementation of vApplicationGetIdleTaskMemory() to provide the memory that is
 * used by the Idle task. */
void vApplicationGetIdleTaskMemory( StaticTask_t ** ppxIdleTaskTCBBuffer,
                                    StackType_t ** ppxIdleTaskStackBuffer,
                                    uint32_t * pulIdleTaskStackSize )
{
/* If the buffers to be provided to the Idle task are declared inside this
 * function then they must be declared static - otherwise they will be allocated on
 * the stack and so not exists after this function exits. */
    static StaticTask_t xIdleTaskTCB;
    static StackType_t uxIdleTaskStack[ configMINIMAL_STACK_SIZE ];

    /* Pass out a pointer to the StaticTask_t structure in which the Idle task's
     * state will be stored. */
    *ppxIdleTaskTCBBuffer = &xIdleTaskTCB;

    /* Pass out the array that will be used as the Idle task's stack. */
    *ppxIdleTaskStackBuffer = uxIdleTaskStack;

    /* Pass out the size of the array pointed to by *ppxIdleTaskStackBuffer.
     * Note that, as the array is necessarily of type StackType_t,
     * configMINIMAL_STACK_SIZE is specified in words, not bytes. */
    *pulIdleTaskStackSize = configMINIMAL_STACK_SIZE;
}
/*-----------------------------------------------------------*/

/* configUSE_STATIC_ALLOCATION and configUSE_TIMERS are both set to 1, so the
 * application must provide an implementation of vApplicationGetTimerTaskMemory()
 * to provide the memory that is used by the Timer service task. */
void vApplicationGetTimerTaskMemory( StaticTask_t ** ppxTimerTaskTCBBuffer,
                                     StackType_t ** ppxTimerTaskStackBuffer,
                                     uint32_t * pulTimerTaskStackSize )
{
/* If the buffers to be provided to the Timer task are declared inside this
 * function then they must be declared static - otherwise they will be allocated on
 * the stack and so not exists after this function exits. */
    static StaticTask_t xTimerTaskTCB;
    static StackType_t uxTimerTaskStack[ configTIMER_TASK_STACK_DEPTH ];

    /* Pass out a pointer to the StaticTask_t structure in which the Timer
     * task's state will be stored. */
    *ppxTimerTaskTCBBuffer = &xTimerTaskTCB;

    /* Pass out the array that will be used as the Timer task's stack. */
    *ppxTimerTaskStackBuffer = uxTimerTaskStack;

    /* Pass out the size of the array pointed to by *ppxTimerTaskStackBuffer.
     * Note that, as the array is necessarily of type StackType_t,
     * configMINIMAL_STACK_SIZE is specified in words, not bytes. */
    *pulTimerTaskStackSize = configTIMER_TASK_STACK_DEPTH;
}
/*-----------------------------------------------------------*/

static void prvUARTInit( void )
{
    UART0_BAUDDIV = 16;
    UART0_CTRL = 1;
}
/*-----------------------------------------------------------*/

#ifdef __PICOLIBC__
int
_uart_putc(char c, FILE *file)
{
    ( void ) file;

    while( ( UART0_STATE & TX_BUFFER_MASK ) != 0 )
    {
    }

    UART0_DATA = c;
    return (unsigned char) c;
}

static FILE __stdio = FDEV_SETUP_STREAM(_uart_putc, NULL, NULL, _FDEV_SETUP_WRITE);
__attribute__( ( used ) ) FILE *const stdout = &__stdio;
#else
/*-----------------------------------------------------------*/

int __write( int iFile,
             char * pcString,
             int iStringLength )
{
    int iNextChar;

    /* Avoid compiler warnings about unused parameters. */
    ( void ) iFile;

    /* Output the formatted string to the UART. */
    for( iNextChar = 0; iNextChar < iStringLength; iNextChar++ )
    {
        while( ( UART0_STATE & TX_BUFFER_MASK ) != 0 )
        {
        }

        UART0_DATA = *pcString;
        pcString++;
    }

    return iStringLength;
}
/*-----------------------------------------------------------*/

void * malloc( size_t size )
{
    ( void ) size;

    /* This project uses heap_4 so doesn't set up a heap for use by the C
     * library - but something is calling the C library malloc().  See
     * https://freertos.org/a00111.html for more information. */
    printf( "\r\n\r\nUnexpected call to malloc() - should be using pvPortMalloc()\r\n" );
    portDISABLE_INTERRUPTS();

    for( ; ; )
    {
    }
}
#endif
