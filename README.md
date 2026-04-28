# KLRT-ABS: C Implementation and Performance Evaluation

This repository provides a C implementation of the **KLRT-ABS** scheme based on the Pairing-Based Cryptography Library (PBC). The implementation includes the main cryptographic algorithms and an integrated performance test suite.

The program evaluates the running time of each algorithm under different attribute set sizes and reports the average execution time in milliseconds.

## Features

The implementation includes the following algorithms:

- `Setup`
- `KeyGen`
- `Sign`
- `Verify`
- `Trace`
- `HK_Update`
- `SK_Update`
- `HK_Refresh`
- `SK_Refresh`

The code also contains a timing framework for measuring the performance of each algorithm over multiple independent rounds.

## Experimental Parameters

The default parameters used in the implementation are listed below.

| Parameter | Value |
|---|---:|
| Security level | 80 bits |
| Pairing type | Type A |
| `q` bits | 512 |
| `r` bits | 160 |
| Message length | 200 bits |
| Threshold `d` | 4 |
| Time depth `L` | 4 |
| Number of test rounds | 100 |
| Attribute set sizes | 4, 8, 12, 16, 20, 24, 28 |

## Environment

The implementation is designed for Linux environments and was configured for the following experimental setting:

| Item | Description |
|---|---|
| OS | Ubuntu 20.04 |
| CPU | Intel Core i7-1165G7 @ 2.80GHz |
| RAM | 16 GB |
| Cryptographic library | PBC 0.5.14 |
| Pairing curve | Type A pairing |

Actual running time may vary depending on hardware, compiler options, and system load.

## Dependencies

The following dependencies are required:

- GCC
- GMP library
- PBC library

On Ubuntu, the basic dependencies can be installed by:

```bash
sudo apt update
sudo apt install build-essential libgmp-dev
```

The PBC library should also be installed before compiling the program.

## Compilation

Compile the source file with:

```bash
gcc KLRT-ABS.c -o klrt_abs -lpbc -lgmp -lm
```

If a `Makefile` is provided, the program can also be compiled by:

```bash
make
```

## Running the Program

Run the compiled program with:

```bash
./klrt_abs
```

The program will automatically execute the integrated test suite for different attribute set sizes.

## Output

The program prints timing results for each algorithm, including:

- Average execution time
- Standard deviation
- Minimum running time
- Maximum running time
- Number of test rounds

At the end of execution, the program outputs a summary table similar to the following:

```text
KLRT-ABS Performance Results (Average)

| k  | Setup | KeyGen | Sign | Verify | Trace | HK_Upd | SK_Upd | HK_Ref | SK_Ref |
|----|-------|--------|------|--------|-------|--------|--------|--------|--------|
|  4 |  ...  |  ...   | ...  |  ...   | ...   |  ...   |  ...   |  ...   |  ...   |
|  8 |  ...  |  ...   | ...  |  ...   | ...   |  ...   |  ...   |  ...   |  ...   |
```

All timing results are measured in milliseconds.

## Project Structure

```text
.
├── KLRT-ABS.c      # Main implementation and performance test suite
├── README.md       # Project documentation
├── Makefile        # Optional build script
└── .gitignore      # Git ignore rules
```

## Important Notes

This implementation is intended for academic research and experimental evaluation.

Before compilation, please ensure that all comments in the C source code use valid C comment syntax. For example, Chinese section markers such as:

```c
# 设置算法
```

should be changed to:

```c
// 设置算法
```

or:

```c
/*
 * 设置算法
 */
```

Otherwise, the compiler may report preprocessing errors.

## Academic Use

This repository can be used for:

- Reproducing experimental results of the KLRT-ABS scheme
- Evaluating the performance of pairing-based cryptographic algorithms
- Studying attribute-based signature mechanisms
- Measuring the cost of key update and key refresh operations

## Disclaimer

This code is provided for research and educational purposes only. It has not been audited for production-level security and should not be used in real-world cryptographic systems without further review, optimization, and formal validation.

## License

This project is released for academic and research purposes.
