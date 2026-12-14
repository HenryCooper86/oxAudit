import asyncio


async def main():
    await asyncio.sleep(0)


asyncio.run(main(), debug=True)
app.run(port=8080, debug=False)
