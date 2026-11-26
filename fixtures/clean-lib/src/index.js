import "dotenv/config";

// Normal library code: reads its own config from env and calls an API.
export async function getUser(id) {
  const res = await fetch(`https://api.example.com/users/${id}`, {
    headers: { authorization: `Bearer ${process.env.API_TOKEN}` },
  });
  return res.json();
}
