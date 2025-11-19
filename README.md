# C++ Packet Sniffer (WinPcap/Npcap)

A lightweight packet sniffer and protocol analyzer built in **C++** using the **Npcap/WinPcap** API.  
This project captures live network traffic on Windows and decodes packets across OSI Layers 2–4.

## 🚀 Features
- Live packet capture using Npcap
- Parses **Ethernet**, **IPv4**, **TCP**, **UDP**, and **ICMP**
- Displays source/destination MAC, IP, ports, and TCP flags
- Real-time traffic output to console
- Interface selection (Wi-Fi, Ethernet, etc.)
- Fully implemented in **one clean C++ file**

## 🛠 Technologies Used
- C++
- Npcap  API
- Visual Studio (MSVC)
- Windows Sockets (Winsock2)


## 🔧 Build Instructions (Windows + Visual Studio)
1. Install **Npcap** (with WinPcap API compatibility).
2. Install **Npcap SDK** and extract it.
3. In Visual Studio:
   - Create a **Console App (C++)**
   - Add Include Directory:
     ```
     <YOUR_PATH>\npcap-sdk\Include
     ```
   - Add Library Directory:
     ```
     <YOUR_PATH>\npcap-sdk\Lib\x64
     ```
   - Add Linker Dependencies:
     ```
     wpcap.lib
     Packet.lib
     Ws2_32.lib
     ```
4. Build in **x64** mode.
5. Run executable **as Administrator**.

## 🧪 Testing the Sniffer
- Open the program and select your network interface  
- Load a webpage → see TCP traffic on ports 80/443  
- Run: ping google.com
→ see ICMP packets  




