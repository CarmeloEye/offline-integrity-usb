S=$(mktemp -d); mkdir -p $S/t/boot $S/usb; ln -s $S/usb $S/t/boot/efi
real_dir() { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(realpath -e "$1")" = "$1" ]; }
real_dir $S/t/boot && echo "PASS plain /boot accepted"; real_dir $S/t/boot/efi || echo "PASS symlinked /boot/efi refused"
rm $S/t/boot/efi; mkdir $S/t/boot/efi; real_dir $S/t/boot/efi && echo "PASS plain /boot/efi accepted"
mv $S/t/boot $S/realboot; ln -s realboot $S/t/boot 2>/dev/null; ln -sfn $S/realboot $S/t/boot; real_dir $S/t/boot/efi || echo "PASS /boot/efi under a symlinked /boot refused"
