import asyncio
import json
import httpx

async def main():
    with open("Night_Watch_Night_0.json", "r", encoding="utf-8") as f:
        data = json.load(f)

    async with httpx.AsyncClient(base_url="http://127.0.0.1:8001", timeout=10.0) as client:
        r = await client.get("/health")
        assert r.status_code == 200 and r.json() == {"status": "ok"}, f"Health failed: {r.text}"
        print("Health check OK")

        deliveries = data["deliveries"]
        # Deliver in exact file order (note: seq 4 comes before seq 3!)
        tasks = []
        for idx, d in enumerate(deliveries):
            async def send_one(i, item):
                if item["event"]["seq"] == 3:
                    await asyncio.sleep(0.05)  # simulate 50ms stagger in OOO wave
                resp = await client.post("/decide", json=item["event"])
                assert resp.status_code == item["status"], f"Seq {item['event']['seq']} status {resp.status_code} != {item['status']}"
                body = resp.json()
                expected = item["body"]
                for k, v in expected.items():
                    if k == "explanation":
                        continue
                    assert body.get(k) == v, f"Seq {item['event']['seq']} mismatch on {k}: got {body.get(k)} != {v}"
                print(f"Seq {item['event']['seq']} ({item['event']['type']}) PASSED -> {body['decision']}")

            if d.get("wave") == "ooo":
                tasks.append(asyncio.create_task(send_one(idx, d)))
            else:
                if tasks:
                    await asyncio.gather(*tasks)
                    tasks.clear()
                await send_one(idx, d)

        if tasks:
            await asyncio.gather(*tasks)
        print("\nALL NIGHT 0 CHECKS PASSED PERFECTLY!")

if __name__ == "__main__":
    asyncio.run(main())