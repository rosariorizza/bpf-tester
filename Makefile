all: build_broke_without_printk build_header_parser build_broke_with_printk

build_broke_without_printk:
	make -C src/broke_without_printk

build_broke_with_printk:
	make -C src/broke_with_printk

build_header_parser:
	make -C src/header_parser


clean:
	make -C src/broke_without_printk clean
	make -C src/header_parser clean

install:
	apt-get -y install sudo
	sudo apt update
	sudo apt-get install -y --no-install-recommends \
        libelf1 libelf-dev zlib1g-dev \
        make clang llvm

run_header_parser: install build_header_parser
	sudo ./src/header_parser/bootstrap eth0

run_broke_without_printk: install build_broke_without_printk
	sudo ./src/broke_without_printk/bootstrap lo

run_broke_with_printk: 
	sudo ./src/broke_with_printk/bootstrap

