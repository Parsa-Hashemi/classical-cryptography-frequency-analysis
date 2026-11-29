<div align="center">
  <h1>K.N. Toosi University of Technology</h1>
  <h2>Classical Cryptography and Cryptanalysis with Frequency Analysis</h2>
  <h3>Discrete Mathematics Course Project</h3>
  <br>
  <p><strong>Course Instructor:</strong> Dr. Khasteh &nbsp;&nbsp; | &nbsp;&nbsp; <strong>Head TA:</strong> Engineer Ghorbani</p>
  <br>
  <p>
    <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3.10+">
    <img src="https://img.shields.io/badge/Course-Discrete_Mathematics-0F766E?style=for-the-badge" alt="Discrete Mathematics">
    <img src="https://img.shields.io/badge/Topic-Classical_Cryptography-D97706?style=for-the-badge" alt="Classical Cryptography">
    <img src="https://img.shields.io/badge/Purpose-Educational-7C3AED?style=for-the-badge" alt="Educational">
  </p>
</div>

---

## Project Overview

This repository is an educational project covering classical cryptography, cryptanalysis, and statistical text analysis. It includes implementations of the **Caesar, Substitution, Vigenère, and Hill** ciphers, along with frequency analysis, automated cracking methods, experiments, tests, and generated reports.

The project is organized into independent sections. Each section contains source code, tests, sample data, documentation, and experiment outputs.

## Team Members

| Name | Student Number | Section |
|:---|:---:|:---|
| Parsa Tabatabaei | `40420993` | Substitution |
| Mohammad Ali Jafari | `40418153` | Caesar |
| Parsa Hashemi Saadat | `40424193` | Vigenère and Hill |

## Project Sections

| Section | Core Idea | Highlights |
|:---:|:---|:---|
| Caesar | Fixed letter shifts using modular arithmetic | Brute force, chi-square, frequency analysis, and performance measurements |
| Substitution | Full permutation of an alphabet | Frequency analysis, Hill climbing, simulated annealing, and Persian support |
| Vigenère | Periodic encryption with a text key | Index of coincidence, Kasiski test, key-length estimation, and key recovery |
| Hill | Block cipher based on a key matrix | Modular linear algebra, matrix invertibility checks, and known-plaintext attack |

## General Features

- Encryption and decryption with a known key
- Direct text input or UTF-8 file input
- Command-line interface and interactive menu
- Unkeyed attacks for some ciphers
- Character-frequency analysis and reference-language comparison
- Bigram and trigram analysis
- Shannon entropy and index-of-coincidence calculations
- Experiments with texts of different lengths
- Accuracy and runtime measurements
- CSV and JSON reports and PNG charts
- Automated tests for implementation correctness

## Architecture Overview

```text
Input text
    │
    ├── Encryption with known key ─────────────┐
    │                                           │
    ├── Decryption with known key               │
    │                                           ▼
    ├── Statistical analysis ──────────► Text and reports
    │      ├── Character frequencies          ▲
    │      ├── Bigrams and trigrams           │
    │      ├── Shannon entropy                 │
    │      └── Index of coincidence            │
    │                                           │
    └── Cryptanalysis without key ─────────────┘
           ├── Brute force
           ├── Chi-square
           ├── Frequency analysis
           ├── Kasiski test
           └── Heuristic search
```

## Algorithms

### Caesar Cipher

In the Caesar cipher, each letter is shifted by a fixed value in a 26-letter alphabet:

```text
Encryption: E_k(x) = (x + k) mod 26
Decryption: D_k(y) = (y - k) mod 26
```

The key space contains only 26 possibilities, so every key can be tested. The implementation also uses chi-square and frequency comparisons to estimate the most likely key automatically.

- Preserves letter case
- Leaves spaces, numbers, punctuation, and non-English characters unchanged
- Includes brute-force key search
- Compares results using chi-square and common n-gram methods
- Measures accuracy and execution time
- Generates CSV reports and frequency, accuracy, and timing charts

### Substitution Cipher

In a monoalphabetic substitution cipher, the key is a permutation of the alphabet:

```text
Encryption: C_i = π(P_i)
Decryption: P_i = π⁻¹(C_i)
```

- Supports random or user-supplied valid permutations
- Uses English and Persian reference frequencies
- Improves an initial frequency-based key with hill climbing
- Supports simulated annealing
- Scores candidate plaintexts with bigram and trigram models
- Generates JSON reports and PNG charts
- Supports English and Persian text

The key space is `26!` for English and is therefore impractical to search exhaustively. The project uses statistical and heuristic methods instead.

### Vigenère Cipher

The Vigenère cipher uses a periodic text key:

```text
Encryption: C_i = (P_i + K_(i mod m)) mod 26
Decryption: P_i = (C_i - K_(i mod m)) mod 26
```

- Estimates key length using the index of coincidence and repeated-n-gram distances
- Splits ciphertext into independent Caesar-cipher columns
- Recovers each column with frequency and chi-square analysis
- Ranks candidate plaintexts and recovered keys
- Measures character, text, and key recovery accuracy

If the key length is `m`, the key space is `26^m`, making exhaustive search impractical for longer keys.

### Hill Cipher

The Hill cipher encrypts letter blocks with a key matrix:

```text
Encryption: C = K × P mod 26
Decryption: P = K⁻¹ × C mod 26
```

- Supports configurable square matrix dimensions
- Validates determinants and modular inverses
- Supports block padding options
- Recovers the key from known plaintext/ciphertext pairs
- Runs benchmarks across text lengths and matrix sizes

The key matrix must be invertible modulo 26. The implementation uses modular linear algebra and validates recovered keys by re-encrypting the source text.

## Requirements

- Python 3.10 or newer
- `pip`
- Matplotlib for chart generation
- pytest for Caesar cipher tests

## Quick Start

Clone the repository and enter it:

```powershell
git clone https://github.com/Parsa-Hashemi/classical-cryptography-frequency-analysis.git
cd classical-cryptography-frequency-analysis
```

Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Choose a project section, install its dependencies, and run it:

```powershell
python -m pip install -r requirements.txt
python main.py
```

Every section also has its own README and command-line examples.

## Quick Examples

### Caesar

```powershell
python main.py encrypt --text "Hello, World!" --key 3
python main.py decrypt --text "Khoor, Zruog!" --key 3
python main.py brute-force --text "Khoor, Zruog!"
python main.py crack --text "Khoor, Zruog!"
```

### Substitution

```powershell
python main.py generate-key --language en --seed 1405
python main.py encrypt --text "Hello world!" --key zyxwvutsrqponmlkjihgfedcba
python main.py break --language en --algorithm frequency --input output/ciphertext.txt
```

### Vigenère

```powershell
python main.py encrypt --text "Attack at dawn!" --key LEMON
python main.py decrypt --text "Lxfopv ef rnhr!" --key LEMON
python main.py break --input output/ciphertext.txt --max-key-length 15
```

### Hill

```powershell
python main.py hill-encrypt --text "HELP" --key-matrix "3,3;2,5" --padding none
python main.py hill-decrypt --text "HIAT" --key-matrix "3,3;2,5" --padding none
python main.py hill-attack --plaintext "HELP" --ciphertext "HIAT" --block-size 2
```

## Generated Outputs

Depending on the section and operation, the project can generate:

- Encrypted, decrypted, or recovered text
- Character, bigram, and trigram frequency reports
- Plaintext/ciphertext entropy comparisons
- Recovery rates for different text lengths
- Encryption, decryption, and cryptanalysis runtimes
- CSV and JSON data
- Analytical PNG charts

## Running Tests

Enter the relevant section and run its tests:

```powershell
# Caesar
python -m pytest

# Substitution, Vigenère, and Hill
python -m unittest discover -s tests -v
```

## Limitations

- Cryptanalysis quality depends on text length and reference-corpus quality.
- Short texts may not produce an exact or reliable result.
- Benchmark runtime depends on hardware and system load.
- Most implementations are designed primarily for English text.
- Classical ciphers are insecure against modern cryptographic attacks.
- These implementations are intended for educational purposes only.

## Mathematical Concepts

- Modular arithmetic and equivalence classes
- Permutations and bijective functions
- Matrices, determinants, and modular inverses
- Probability and statistical text analysis
- Shannon entropy and the index of coincidence
- Search and optimization algorithms
- Time and memory complexity

---

<div align="center">
  <h3>K.N. Toosi University of Technology</h3>
  <p><strong>Classical Cryptography and Cryptanalysis with Frequency Analysis</strong></p>
  <p>Discrete Mathematics Course Project</p>
</div>
