using ConfuserNext.Core.Services;
using Xunit;

namespace ConfuserNext.Tests.Core {
	public class RandomServiceTests {
		static byte[] Draw(RandomGenerator rng, int n) => rng.NextBytes(n);

		[Fact]
		public void GetRandomGenerator_SameId_IsRepeatable() {
			var svc = new RandomService("seed");
			byte[] first = Draw(svc.GetRandomGenerator("X"), 64);
			byte[] second = Draw(svc.GetRandomGenerator("X"), 64);
			Assert.Equal(first, second);
		}

		[Fact]
		public void GetRandomGenerator_IsIndependentOfCallOrder() {
			// Requesting an unrelated generator in between must not perturb the stream for "X".
			var a = new RandomService("seed");
			byte[] baseline = Draw(a.GetRandomGenerator("X"), 64);

			var b = new RandomService("seed");
			Draw(b.GetRandomGenerator("Y"), 64);
			Draw(b.GetRandomGenerator("Z"), 64);
			byte[] afterOthers = Draw(b.GetRandomGenerator("X"), 64);

			Assert.Equal(baseline, afterOthers);
		}

		[Fact]
		public void GetRandomGenerator_DifferentIds_Differ() {
			var svc = new RandomService("seed");
			byte[] x = Draw(svc.GetRandomGenerator("X"), 64);
			byte[] y = Draw(svc.GetRandomGenerator("Y"), 64);
			Assert.NotEqual(x, y);
		}

		[Fact]
		public void SameSeed_ProducesSameSequence_AcrossServiceInstances() {
			byte[] one = Draw(new RandomService("seed").GetRandomGenerator("X"), 128);
			byte[] two = Draw(new RandomService("seed").GetRandomGenerator("X"), 128);
			Assert.Equal(one, two);
		}
	}
}
