
import { MongoDBConnection } from "./MongoDBConnection.js";

export { MongoDBConnection };

export default {
  async fetch(request, env) {
    const id = env.MONGODB_CONNECTION.idFromName("pubg-cafe");
    const stub = env.MONGODB_CONNECTION.get(id);
    return stub.fetch(request);
  }
};
