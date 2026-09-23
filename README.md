# ❤️ HeartOS

> *"Build the heart first. Then give it blood, nerves, immune defenses, senses, and eventually a voice."*

**HeartOS** is an experimental 64-bit operating system and cybernetic platform where kernel architecture, system telemetry, diagnostics, and recovery mechanisms are built as a literal, working analogy of the human cardiovascular system.

Real computing mechanisms map directly to biological concepts: the scheduler is the pulse, data flow is circulation, permissions are valves, system telemetry is rendered as a live multi-lead ECG, security functions as an immune response, and error recovery is CPR.

---

## 🫀 The Cardiovascular Metaphor

| Human Analogy | HeartOS Subsystem | Technical Implementation |
| :--- | :--- | :--- |
| **Heart** | `HeartKernel` | x86-64 micro/hybrid kernel managing system survival and resources |
| **Heartbeat / Pulse** | `PulseScheduler` | Task scheduling where BPM dynamically maps to real system load |
| **Blood / Circulation** | `BloodMemory` / IPC | Dynamic physical/virtual memory management and lock-free IPC data pipelines |
| **Valves** | `ValveManager` | Strict capability-based permission checks gating syscalls and privileged operations |
| **ECG / Vitals** | `ECGMonitor` | High-frequency (500 Hz class) multi-lead hardware telemetry renderer |
| **Immune System** | `ImmuneGuard` | Process sandboxing, anomaly/arrhythmia detection, and fault isolation |
| **Cardiac Arrest** | Kernel Panic / Crash | Critical system failure or unrecoverable hardware exception |
| **CPR** | `RecoverySystem` | Core Process Recovery, pre-crash checkpoint replay, and emergency boot shell |
| **Brain Connection** | `HeartAI` $\leftrightarrow$ `BrainAI` | Dual-tier cognitive architecture: reflexive protective instincts + reasoning AI |

---

## 🏛️ System Architecture

```
                                  ┌────────────────────────┐
                                  │      USER / SHELL      │
                                  └───────────┬────────────┘
                                              │
                                  ┌───────────▼────────────┐
                                  │   HeartDesktop / HUD   │
                                  │   (OpenGL + Skia GUI)  │
                                  └───────────┬────────────┘
                                              │
                                  ┌───────────▼────────────┐
                                  │        BrainAI         │
                                  │ (Reasoning / LLM / STT)│
                                  └───────────┬────────────┘
                                              │
                                     Heart ↔ Brain Bus
                                              │
                                  ┌───────────▼────────────┐
                                  │        HeartAI         │
                                  │(Sensors / Instincts/NN)│
                                  └───────────┬────────────┘
                                              │
                                  ┌───────────▼────────────┐
                                  │      ValveManager      │
                                  │  [SAFE] [CONFIRM] [BLOCK]
                                  └───────────┬────────────┘
                                              │ HeartOS API / Syscalls
                                  ┌───────────▼────────────┐
                                  │      HeartKernel       │
                                  │ Scheduler │ Memory │IPC│
                                  │ Drivers   │ Security   │
                                  └───────────┬────────────┘
                                              │
                                  ┌───────────▼────────────┐
                                  │   x86-64 Hardware      │
                                  └────────────────────────┘
```

---

## 🧠 Dual-Tier Cognitive Architecture

HeartOS introduces a strict separation between low-level system integrity and high-level artificial intelligence:

1. **HeartAI (Reflexive & Protective)**:
   * Senses CPU load, RAM pressure, crash frequencies, temperatures, and syscall rates.
   * Runs a compact C/C++ neural network classifying system states (`NORMAL`, `HIGH_LOAD`, `MEMORY_PRESSURE`, `ANOMALY`, `CRITICAL`).
   * Evaluates conditions through the **Instinct Engine** for rapid, deterministic emergency responses.

2. **BrainAI (Cognitive & Reasoning)**:
   * Handles natural language processing, hands-free voice command parsing, and deep root-cause analysis of system degradation.
   * Proposes corrective actions to the user or kernel.

3. **Valve Safety Isolation**:
   * AI components never execute unconstrained ring-0 instructions or arbitrary memory modifications.
   * Every proposed privileged action passes through `ValveManager` (`SAFE` $\rightarrow$ auto-execute; `CONFIRM` $\rightarrow$ request user validation; `BLOCK` $\rightarrow$ reject).

---

## 🎨 Cybernetic GUI & Design System

The HeartOS user interface is designed as a zero-latency clinical/cybernetic surgical HUD:

* **Hybrid Rendering Pipeline**:
  * **Raw OpenGL + GLSL**: Central interactive 3D heart mesh with real-time myocardial wall strain heatmaps.
  * **Skia / Instanced Geometry**: Hardware-accelerated 2D vector HUD dials and 500 Hz multi-lead ECG polylines.
  * **Dear ImGui**: Real-time diagnostic overlays and calibration tooling.
* **Lock-Free Telemetry**:
  * Hardware telemetry writes into lock-free circular ring buffers in shared memory, decoupled from the 60 FPS UI rendering thread.

### Visual Design Tokens

* **Arterial Crimson** (`#FF2A4B`) — Critical alerts, systolic wave peaks, emergency actions.
* **Venous Cyan** (`#00F0FF`) — Telemetry labels, interactive controls, HUD borders.
* **Sinus Neon Green** (`#00FF88`) — Nominal steady-state metrics, SpO2, stable ECG signals.
* **Typography**: *Orbitron* (Headers & Metrics), *Rajdhani* (Interface text), *JetBrains Mono* (Telemetry & Logs).

---

## 📁 Repository Structure

```text
HeartOS/
├── boot/                   # Bootloader stages (HeartBoot / Multiboot2)
│   └── HeartBoot/
│       ├── stage1/         # Real-mode 16-bit boot code
│       └── stage2/         # Protected-mode and long-mode transitions
├── kernel/                 # Core x86-64 operating system kernel
│   ├── arch/x86_64/        # GDT, IDT, ISRs, paging, context switching
│   ├── memory/             # Physical (BloodMemory) & virtual memory managers
│   ├── scheduler/          # Task control blocks and PulseScheduler
│   ├── ipc/                # Lock-free ring buffers and message channels
│   ├── drivers/            # Console, keyboard, timer, serial, framebuffer
│   ├── filesystem/         # VFS layer and HeartFS / FAT32 drivers
│   └── syscall/            # System call dispatcher
├── heart/                  # HeartAI telemetry & instinct engine
│   ├── sensors/            # Telemetry collectors
│   ├── neural/             # Compact neural network implementation
│   └── instincts/          # Fast deterministic reaction rules
├── brain/                  # BrainAI higher-order cognition
│   ├── reasoning/          # Process investigation and diagnosis
│   └── planning/           # Action proposal engine
├── valve/                  # ValveManager permission & access control layer
├── gui/                    # HeartDesktop & HeartMonitor UI application
│   ├── renderer/           # OpenGL / Skia / ImGui composition pipeline
│   ├── heart3d/            # 3D organ mesh, shaders, and tissue strain
│   └── voice/              # Hands-free audio HUD & oscilloscope
├── assets/                 # Shaders, 3D meshes, fonts, sounds
└── tests/                  # Unit tests and subsystem validation suites
```

---

## 🗺️ Development Roadmap

- [x] **Phase 0 — Toolchain & Environment**: GCC cross-compiler (`x86_64-elf`), NASM, QEMU, GDB.
- [ ] **Phase 1 — HeartBoot**: 16-bit real mode $\rightarrow$ 32-bit protected mode $\rightarrow$ 64-bit long mode bootloader.
- [ ] **Phase 2 — HeartKernel Core**: GDT, IDT, ISR exception handling, physical memory manager (`BloodMemory`), paging, and `HeartTerm v0`.
- [ ] **Phase 3 — Pulse Scheduling**: PCB structures, timer interrupts, assembly context switching, and `PulseScheduler`.
- [ ] **Phase 4 — HeartFS & Valves**: Storage drivers, VFS, directory trees, and initial permission checks.
- [ ] **Phase 5 — HeartGUI Simulator**: Desktop host-prototyped OpenGL + Skia cybernetic HUD with live 3D heart and ECG rendering.
- [ ] **Phase 6 — Real System Vitals**: Connect real kernel scheduler/memory metrics to dynamic BPM and ECG wave formulas.
- [ ] **Phase 7 — ImmuneGuard**: Process sandboxing, arrhythmia detection, and automated mitigation.
- [ ] **Phase 8 — HeartAI & Voice**: Speech recognition integration, intent parsing, and permission valve gating.
- [ ] **Phase 9 — CPR (Fault Tolerance)**: Service isolation, structured Cardiac Records logging, and pre-crash checkpoint replay.

---

## 🛠️ Prerequisites & Build Setup

### Required Tools
* **Cross-Compiler**: `x86_64-elf-gcc`, `x86_64-elf-binutils`
* **Assembler**: `nasm`
* **Build System**: `make`, `cmake`
* **Virtualization**: `qemu-system-x86_64` with KVM / WHPX acceleration
* **Debugger**: `gdb`

### Quick Start
```bash
# Build the bootloader and kernel
make

# Launch in QEMU emulator
make run

# Launch with GDB debugging enabled
make debug
```

---

## 📜 License
This project is licensed under the MIT License — see the LICENSE file for details.
