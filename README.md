1. สร้าง repo ใหม่บน GitHub แล้วอัปโหลดไฟล์ทั้งหมดในโฟลเดอร์นี้ (ต้องมี .github/workflows/build.yml)
2. แท็บ Actions → build-dylib → รอให้เสร็จ → ดาวน์โหลด artifact "cleoprobe-dylib"
3. inject cleoprobe.dylib เข้า IPA (Newthings 1.0.10) แล้ว sideload ตามปกติ
4. เปิดเกมค้างไว้สัก 10-20 วินาที (ผ่านหน้าเมนู)
5. เปิดแอป Files → ในเครื่อง → Newthings iOS → ไฟล์ cleo_probe.log แล้วส่งเนื้อหามาให้
