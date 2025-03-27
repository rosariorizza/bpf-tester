# eeBPF (enhanced eBPF)

### **1. Get submodules**

After clone the repo, update the git submodule with following commands:

```sh
git submodule update --init --recursive
```

### **2. Install dependencies**

On Ubuntu, you may run `make install` to install dependencies.

### **3. Build the project**

To build the project, run the following command:

```sh
make build
```

### **4. Run the Project**

You can run the binary with:

```console
sudo src/bootstrap <interface-name>
```

## **License**
I used eunomia-bpf template to create this project.
Eumonia-bpf is licensed under the MIT License. See the **[LICENSE](LICENSE)** file for more information.
