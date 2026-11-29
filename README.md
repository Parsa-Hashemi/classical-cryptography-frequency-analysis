<div align="center">
  <h1>K.N. Toosi University of Technology</h1>
  <h2>Classical Cryptography and Cryptanalysis with Frequency Analysis</h2>
  <h3>Discrete Mathematics Course Project</h3>
  <br>
  <p><strong>Course Instructor:</strong> Dr. Khasteh &nbsp;&nbsp; | &nbsp;&nbsp; <strong>Head TA:</strong> Engineer Ghorbani</p>
  <br>
  <p>
    <a href="README_FA.md">فارسی</a> | <strong>English</strong>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3.10+">
    <img src="https://img.shields.io/badge/Course-Discrete_Mathematics-0F766E?style=for-the-badge" alt="Discrete Mathematics">
    <img src="https://img.shields.io/badge/Topic-Classical_Cryptography-D97706?style=for-the-badge" alt="Classical Cryptography">
    <img src="https://img.shields.io/badge/Purpose-Educational-7C3AED?style=for-the-badge" alt="Educational">
  </p>
</div>

---

## Project Overview

This repository is an educational project covering classical cryptography, cryptanalysis, and statistical text analysis. It includes implementations of the **Caesar, Substitution, Vigenère, and Hill** ciphers, with tests, sample data, reports, and experiment outputs.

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
| Substitution | Full permutation of an alphabet | Frequency analysis, hill climbing, simulated annealing, and Persian support |
| Vigenère | Periodic encryption with a text key | Index of coincidence, Kasiski test, key-length estimation, and key recovery |
| Hill | Block cipher based on a key matrix | Modular linear algebra, matrix invertibility checks, and known-plaintext attack |

## General Features

- Encryption and decryption with a known key
- Direct text input or UTF-8 file input
- Command-line interface and interactive menu
- Unkeyed attacks for selected ciphers
- Character-frequency analysis and reference-language comparison
- Bigram and trigram analysis
- Shannon entropy and index-of-coincidence calculations
- Experiments with texts of different lengths
- Accuracy and runtime measurements
- CSV and JSON reports and PNG charts
- Automated tests for implementation correctness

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

Install the section's dependencies and run it:

```powershell
python -m pip install -r requirements.txt
python main.py
```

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
